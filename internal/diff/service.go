package diff

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/snapshot"
	"github.com/jklqw/strata/internal/store"
)

const (
	defaultMaxRetries     = 3
	defaultRetryBaseDelay = 50 * time.Millisecond
)

// SandboxLookup resolves persisted sandbox records and directories.
type SandboxLookup interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	SandboxDir(id string) (string, error)
}

// ImageLayerResolver verifies and returns ordered [base, ...toolchains] layer directories.
type ImageLayerResolver interface {
	PrepareMount(ctx context.Context, imageRef string, toolchains ...string) ([]layers.VerifiedMountLayer, error)
}

// OwnerLocker acquires a shared per-owner lock so GC cannot prune chunks while manifests stream.
type OwnerLocker interface {
	RLockOwner(ownerID string) func()
}

// Options configures a diff Service.
type Options struct {
	DB              *store.Store
	BlobStore       blobstore.BlobStore
	Keys            keys.KeyProvider
	KeyProviderFunc func() (keys.KeyProvider, error)
	Sandboxes       SandboxLookup
	Images          ImageLayerResolver
	OwnerLocker     OwnerLocker
	Cipher          crypto.CipherID
	ChunkConfig     chunker.Config
	UsernsSize      uint32
	CursorSecret    []byte
	TopChangesLimit int
	Logger          *slog.Logger
}

// Service computes bounded-memory diffs between base images, encrypted checkpoints, and live state.
type Service struct {
	db              *store.Store
	blobs           blobstore.BlobStore
	keys            keys.KeyProvider
	keyProviderFunc func() (keys.KeyProvider, error)
	sandboxes       SandboxLookup
	images          ImageLayerResolver
	ownerLocker     OwnerLocker
	fileIndex       *snapshot.FileIndexStore
	sealer          *crypto.Sealer
	chunker         *chunker.Chunker
	usernsSize      uint32
	cursorSecret    []byte
	topChangesLimit int
	logger          *slog.Logger

	keyMu sync.Mutex
}

// NewService validates opts and constructs a diff Service.
func NewService(opts Options) (*Service, error) {
	if opts.Sandboxes == nil {
		return nil, fmt.Errorf("%w: sandboxes store is required", ErrInvalidRequest)
	}
	cipherID := opts.Cipher
	if cipherID == 0 {
		cipherID = crypto.CipherXChaCha20Poly1305
	}
	sealer, err := crypto.NewSealer(crypto.WithCipher(cipherID))
	if err != nil {
		return nil, err
	}

	chunkCfg := opts.ChunkConfig
	if chunkCfg.MinSize == 0 && chunkCfg.AvgSize == 0 && chunkCfg.MaxSize == 0 {
		chunkCfg = chunker.DefaultConfig()
	}
	ch, err := chunker.New(chunkCfg)
	if err != nil {
		return nil, err
	}

	var fi *snapshot.FileIndexStore
	if opts.DB != nil {
		fi, err = snapshot.NewFileIndexStore(opts.DB)
		if err != nil {
			return nil, err
		}
	}

	var secret []byte
	if len(opts.CursorSecret) > 0 {
		if len(opts.CursorSecret) < 16 {
			return nil, fmt.Errorf("%w: cursor secret must be at least 16 bytes", ErrInvalidRequest)
		}
		secret = append([]byte(nil), opts.CursorSecret...)
	} else {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return nil, fmt.Errorf("diff: generate cursor secret: %w", err)
		}
	}

	topN := opts.TopChangesLimit
	if topN <= 0 {
		topN = DefaultTopChanges
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	return &Service{
		db:              opts.DB,
		blobs:           opts.BlobStore,
		keys:            opts.Keys,
		keyProviderFunc: opts.KeyProviderFunc,
		sandboxes:       opts.Sandboxes,
		images:          opts.Images,
		ownerLocker:     opts.OwnerLocker,
		fileIndex:       fi,
		sealer:          sealer,
		chunker:         ch,
		usernsSize:      manifest.NormalizeUsernsSize(opts.UsernsSize),
		cursorSecret:    secret,
		topChangesLimit: topN,
		logger:          logger,
	}, nil
}

// Diff computes a streaming sorted-merge diff for sandboxID according to req.
func (s *Service) Diff(ctx context.Context, sandboxID string, req Request) (Response, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return Response{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	norm, err := req.NormalizeAndValidate()
	if err != nil {
		return Response{}, err
	}

	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return Response{}, fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return Response{}, err
	}
	switch sb.State {
	case sandbox.StateDeleted, sandbox.StateDeleting:
		return Response{}, fmt.Errorf("%w: sandbox %s is deleted", ErrConflict, sb.ID)
	case sandbox.StateCreating:
		return Response{}, fmt.Errorf("%w: sandbox %s is still creating", ErrConflict, sb.ID)
	}
	if norm.To == RefNow {
		switch sb.State {
		case sandbox.StateCold, sandbox.StateEvicting, sandbox.StateHydrating:
			return Response{}, fmt.Errorf("%w: sandbox %s is %s; hydrate or specify to=checkpoint:<id>", ErrConflict, sb.ID, sb.State)
		}
	}

	var cursorPath []byte
	hasCursor := false
	if norm.Cursor != "" {
		cursorPath, err = decodeCursor(s.cursorSecret, norm.Cursor, cursorPayload{
			SandboxID: sb.ID,
			Kind:      norm.Kind,
			Against:   norm.Against,
			To:        norm.To,
			Prefix:    norm.Prefix,
			Change:    norm.Change,
		})
		if err != nil {
			return Response{}, err
		}
		hasCursor = true
	}

	scope := manifest.ScopeKind(norm.Kind)
	needsCheckpoint := norm.Against != RefBase || (norm.To != RefNow)

	var (
		unlockOwner func()
		kp          keys.KeyProvider
		idKey       keys.DerivedKey
		haveKeys    bool
	)
	if needsCheckpoint {
		if s.db == nil || s.blobs == nil {
			return Response{}, fmt.Errorf("%w: checkpoint diff requires db and blobstore", ErrUnavailable)
		}
		kp, err = s.resolveKeyProvider()
		if err != nil {
			return Response{}, err
		}
		if s.ownerLocker != nil {
			unlockOwner = s.ownerLocker.RLockOwner(sb.OwnerID)
			defer unlockOwner()
		}
	} else if kpTry, kpErr := s.resolveKeyProviderOptional(); kpErr == nil && kpTry != nil {
		if k, kErr := kpTry.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, 0); kErr == nil {
			idKey = k
			defer idKey.Zeroize()
			haveKeys = true
		}
	}

	scanCtx, cancelScan := context.WithTimeout(ctx, norm.Timeout)
	defer cancelScan()

	var (
		leftSrc          EntrySource
		rightSrc         EntrySource
		leftCP           cpRecord
		leftRoot         manifest.Root
		leftManKey       keys.DerivedKey
		haveLeftCP       bool
		rightCP          cpRecord
		rightRoot        manifest.Root
		rightManKey      keys.DerivedKey
		haveRightCP      bool
		compareBaseFn    func(context.Context, *manifest.Entry, *manifest.Entry) (bool, error)
		liveStatsFn      func() liveStats
		againstCpID      string
		toCpID           string
		againstBaseOvl   bool
		consistent       = true
		consistencyNotes []string
	)

	// 1. Pre-load any checkpoint roots first so we can derive idKey matching the checkpoint's
	// key_version when comparing against base layers or live disk after key rotation.
	if norm.Against != RefBase {
		cp, root, mk, cErr := s.loadCheckpointAndRoot(scanCtx, sb, scope, norm.Against, kp)
		if cErr != nil {
			return Response{}, cErr
		}
		defer mk.Zeroize()
		leftCP, leftRoot, leftManKey, haveLeftCP = cp, root, mk, true
		againstCpID = cp.id
	}
	if norm.To != RefNow {
		cp, root, mk, cErr := s.loadCheckpointAndRoot(scanCtx, sb, scope, norm.To, kp)
		if cErr != nil {
			return Response{}, cErr
		}
		defer mk.Zeroize()
		rightCP, rightRoot, rightManKey, haveRightCP = cp, root, mk, true
		toCpID = cp.id
	}

	if needsCheckpoint {
		var idVer uint32
		switch {
		case haveLeftCP && norm.To == RefNow:
			idVer = leftManKey.KeyVersion
		case norm.Against == RefBase && haveRightCP:
			idVer = rightManKey.KeyVersion
		case haveLeftCP:
			idVer = leftManKey.KeyVersion
		case haveRightCP:
			idVer = rightManKey.KeyVersion
		}
		idKey, err = kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, idVer)
		if err != nil {
			return Response{}, fmt.Errorf("%w: derive id key: %w", ErrUnavailable, err)
		}
		defer idKey.Zeroize()
		haveKeys = true
	}

	// 2. Build left ("against") streaming source.
	if norm.Against == RefBase {
		if scope == manifest.ScopeHome {
			leftSrc = EmptySource{}
		} else {
			if s.images == nil {
				return Response{}, fmt.Errorf("%w: image registry is required for system diff vs base", ErrUnavailable)
			}
			verifiedLayers, lErr := s.images.PrepareMount(scanCtx, sb.Image, sb.Toolchains...)
			if lErr != nil {
				return Response{}, fmt.Errorf("%w: resolve base layers for %s: %w", ErrUnavailable, sb.Image, lErr)
			}
			layerDirs := make([]string, 0, len(verifiedLayers))
			for _, vl := range verifiedLayers {
				layerDirs = append(layerDirs, vl.DiffDir)
			}
			leftSrc, compareBaseFn, err = newOverlayBaseSource(scanCtx, baseSourceOptions{
				LayerDirs:     layerDirs,
				NamespaceSize: s.usernsSize,
				Chunker:       s.chunker,
				IDKey:         idKey,
				Logger:        s.logger,
			})
			if err != nil {
				return Response{}, err
			}
			againstBaseOvl = true
		}
	} else {
		if leftCP.volatileFiles > 0 {
			consistent = false
			consistencyNotes = append(consistencyNotes, fmt.Sprintf("source checkpoint %s contains volatile files", leftCP.id))
		}
		leftSrc = newManifestSource(scanCtx, leftRoot, s.sealer, leftManKey, s.usernsSize, func(fCtx context.Context, chunkID string) ([]byte, error) {
			return s.fetchBlobWithRetry(fCtx, sb.OwnerID, chunkID)
		})
	}
	defer func() { _ = leftSrc.Close() }()

	// 3. Build right ("to") streaming source.
	if norm.To == RefNow {
		sbDir, dErr := s.sandboxes.SandboxDir(sb.ID)
		if dErr != nil {
			return Response{}, fmt.Errorf("diff: resolve sandbox dir: %w", dErr)
		}
		if sb.State != sandbox.StateStopped {
			consistent = false
			consistencyNotes = append(consistencyNotes, fmt.Sprintf("best-effort live scan while sandbox is %s", sb.State))
		}
		var idxStore *snapshot.FileIndexStore
		forceHash := norm.ForceRehash
		if haveKeys && s.fileIndex != nil {
			idxStore = s.fileIndex
		} else if !haveKeys {
			forceHash = true
		}
		rightSrc, liveStatsFn, err = newLiveSource(scanCtx, liveScanOptions{
			SandboxID:     sb.ID,
			OwnerID:       sb.OwnerID,
			SandboxDir:    sbDir,
			Kind:          scope,
			UIDBase:       sb.UsernsUIDBase,
			NamespaceSize: s.usernsSize,
			ForceHash:     forceHash,
			Chunker:       s.chunker,
			IDKey:         idKey,
			Index:         idxStore,
			Logger:        s.logger,
		})
		if err != nil {
			return Response{}, err
		}
	} else {
		if rightCP.volatileFiles > 0 {
			consistent = false
			consistencyNotes = append(consistencyNotes, fmt.Sprintf("target checkpoint %s contains volatile files", rightCP.id))
		}
		rightSrc = newManifestSource(scanCtx, rightRoot, s.sealer, rightManKey, s.usernsSize, func(fCtx context.Context, chunkID string) ([]byte, error) {
			return s.fetchBlobWithRetry(fCtx, sb.OwnerID, chunkID)
		})
	}
	defer func() { _ = rightSrc.Close() }()

	deadline, _ := scanCtx.Deadline()
	merged, err := Merge(scanCtx, leftSrc, rightSrc, MergeOptions{
		AgainstBaseOverlay:     againstBaseOvl,
		Prefix:                 []byte(norm.Prefix),
		ChangeFilter:           norm.Change,
		CursorLastPath:         cursorPath,
		HasCursor:              hasCursor,
		Limit:                  norm.Limit,
		TopN:                   s.topChangesLimit,
		NamespaceSize:          s.usernsSize,
		Deadline:               deadline,
		CompareBaseFileContent: compareBaseFn,
	})
	if err != nil {
		return Response{}, err
	}

	var hits, misses uint64
	if liveStatsFn != nil {
		_ = rightSrc.Close()
		st := liveStatsFn()
		hits = st.IndexHits
		misses = st.IndexMisses
		if st.VolatileFiles > 0 {
			consistent = false
			consistencyNotes = append(consistencyNotes, fmt.Sprintf("%d live file(s) mutated during scan", st.VolatileFiles))
		}
	}

	var nextCursor string
	if merged.HasMore && len(merged.LastItemRawPath) > 0 {
		lastItem := merged.Items[len(merged.Items)-1]
		nextCursor, err = encodeCursor(s.cursorSecret, cursorPayload{
			SandboxID:   sb.ID,
			Kind:        norm.Kind,
			Against:     norm.Against,
			To:          norm.To,
			Prefix:      norm.Prefix,
			Change:      norm.Change,
			LastPathB64: lastItem.RawPathB64,
		})
		if err != nil {
			return Response{}, err
		}
	}

	return Response{
		SandboxID:           sb.ID,
		Kind:                norm.Kind,
		Against:             norm.Against,
		AgainstCheckpointID: againstCpID,
		To:                  norm.To,
		ToCheckpointID:      toCpID,
		Consistent:          consistent,
		ConsistencyNote:     strings.Join(consistencyNotes, "; "),
		IndexHits:           hits,
		IndexMisses:         misses,
		Truncated:           merged.Truncated,
		TruncatedReason:     merged.TruncatedReason,
		Summary:             merged.Summary,
		Items:               merged.Items,
		NextCursor:          nextCursor,
	}, nil
}

type cpRecord struct {
	id              string
	scope           manifest.ScopeKind
	seq             uint64
	manifestBlobID  string
	manifestSHA256  string
	treeSummaryHash string
	volatileFiles   uint64
}

func (s *Service) loadCheckpointAndRoot(
	ctx context.Context,
	sb *sandbox.Sandbox,
	scope manifest.ScopeKind,
	ref string,
	kp keys.KeyProvider,
) (cpRecord, manifest.Root, keys.DerivedKey, error) {
	var rec cpRecord
	var row *sql.Row
	if ref == RefLatest {
		row = s.db.DB().QueryRowContext(
			ctx,
			`SELECT id, scope, seq, manifest_blob_id, manifest_sha256, tree_summary_hash
			 FROM checkpoints
			 WHERE sandbox_id = ? AND owner_id = ? AND scope = ? AND status = 'completed'
			 ORDER BY completed_at DESC, seq DESC
			 LIMIT 1`,
			sb.ID, sb.OwnerID, string(scope),
		)
	} else {
		cid := strings.TrimPrefix(ref, CheckpointPrefix)
		row = s.db.DB().QueryRowContext(
			ctx,
			`SELECT id, scope, seq, manifest_blob_id, manifest_sha256, tree_summary_hash
			 FROM checkpoints
			 WHERE sandbox_id = ? AND owner_id = ? AND id = ? AND status = 'completed'`,
			sb.ID, sb.OwnerID, cid,
		)
	}

	var cpScope string
	var seqI int64
	err := row.Scan(&rec.id, &cpScope, &seqI, &rec.manifestBlobID, &rec.manifestSHA256, &rec.treeSummaryHash)
	if errors.Is(err, sql.ErrNoRows) {
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("%w: checkpoint %s not found for sandbox %s", ErrNotFound, ref, sb.ID)
	}
	if err != nil {
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("diff: query checkpoint %s: %w", ref, err)
	}
	if seqI <= 0 {
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("%w: invalid checkpoint seq %d", ErrConflict, seqI)
	}
	rec.seq = uint64(seqI)
	rec.scope = manifest.ScopeKind(cpScope)
	if rec.scope != scope {
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("%w: checkpoint %s has scope %q, expected %q", ErrConflict, rec.id, rec.scope, scope)
	}

	sealedRoot, err := s.fetchBlobWithRetry(ctx, sb.OwnerID, rec.manifestBlobID)
	if err != nil {
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("%w: fetch manifest root %s: %w", ErrUnavailable, rec.manifestBlobID, err)
	}
	rootKeyID, err := crypto.ExtractKeyID(sealedRoot)
	if err != nil {
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("%w: inspect manifest root %s header: %w", ErrConflict, rec.id, err)
	}
	manKey, err := keys.ResolveKeyByID(ctx, kp, sb.OwnerID, keys.PurposeManifest, rootKeyID)
	if err != nil {
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("%w: resolve manifest key for %s: %w", ErrUnavailable, rec.id, err)
	}
	root, _, err := manifest.OpenRoot(s.sealer, manKey, sb.OwnerID, sb.ID, rec.scope, rec.manifestBlobID, rec.manifestSHA256, sealedRoot)
	if err != nil {
		manKey.Zeroize()
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("%w: verify manifest root %s: %w", ErrConflict, rec.id, err)
	}
	if root.Seq != rec.seq || root.TreeSummaryHash != rec.treeSummaryHash {
		manKey.Zeroize()
		return cpRecord{}, manifest.Root{}, keys.DerivedKey{}, fmt.Errorf("%w: checkpoint %s root metadata mismatch", ErrConflict, rec.id)
	}
	return rec, root, manKey, nil
}

func (s *Service) resolveKeyProvider() (keys.KeyProvider, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.keys != nil {
		return s.keys, nil
	}
	if s.keyProviderFunc == nil {
		return nil, fmt.Errorf("%w: key provider not configured", ErrUnavailable)
	}
	kp, err := s.keyProviderFunc()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	s.keys = kp
	return kp, nil
}

func (s *Service) resolveKeyProviderOptional() (keys.KeyProvider, error) {
	if s.keys == nil && s.keyProviderFunc == nil {
		return nil, nil
	}
	return s.resolveKeyProvider()
}

func (s *Service) fetchBlobWithRetry(ctx context.Context, ownerID, chunkID string) ([]byte, error) {
	var lastErr error
	const maxSealedManifestBlob = manifest.MaxManifestChunkPlaintext + 64*1024
	for attempt := 0; attempt <= defaultMaxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		rc, err := s.blobs.Get(ctx, ownerID, chunkID)
		if err == nil {
			data, rErr := io.ReadAll(io.LimitReader(rc, maxSealedManifestBlob+1))
			_ = rc.Close()
			switch {
			case rErr != nil:
				lastErr = rErr
			case len(data) > maxSealedManifestBlob:
				return nil, fmt.Errorf("%w: manifest blob %s exceeds maximum allowed size", ErrConflict, chunkID)
			default:
				return data, nil
			}
		} else {
			lastErr = err
		}
		if !blobstore.IsRetryable(lastErr) || attempt == defaultMaxRetries {
			break
		}
		delay := defaultRetryBaseDelay << attempt
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
	return nil, lastErr
}

// ComputeDigestID is not needed externally; remove unused helper.
