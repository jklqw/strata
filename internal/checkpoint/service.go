package checkpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/snapshot"
	"github.com/jklqw/strata/internal/store"
)

const (
	defaultParallelism       = 4
	defaultMaxConcurrentJobs = 4
	defaultMaxRetries        = 3
	defaultRetryBaseDelay    = 50 * time.Millisecond
	maxUploadBatchCount      = 16
	maxUploadBatchBytes      = 16 * 1024 * 1024
)

// SandboxLookup resolves persisted sandbox records and directories.
type SandboxLookup interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	SandboxDir(id string) (string, error)
}

// ImageLookup resolves image manifests (base digest + layer list) for system checkpoints.
type ImageLookup interface {
	Resolve(ctx context.Context, rawRef string) (images.Manifest, error)
}

// OwnerLocker acquires a shared per-owner lock so GC never runs concurrently
// with checkpoint jobs of the same owner.
type OwnerLocker interface {
	RLockOwner(ownerID string) func()
}

// Options configures a checkpoint Service.
type Options struct {
	DB                *store.Store
	BlobStore         blobstore.BlobStore
	Keys              keys.KeyProvider
	KeyProviderFunc   func() (keys.KeyProvider, error)
	Sandboxes         SandboxLookup
	Images            ImageLookup
	Freezer           snapshot.Freezer
	OwnerLocker       OwnerLocker
	Bus               *events.Bus
	Runner            *jobs.Runner
	Cipher            crypto.CipherID
	ChunkConfig       chunker.Config
	ZstdLevel         int
	Parallelism       int
	MaxConcurrentJobs int
	MaxUploadBPS      int64
	MaxReadBPS        int64
	MaxRetries        int
	RetryBaseDelay    time.Duration
	UsernsSize        uint32
	Logger            *slog.Logger
	FaultHook         func(phase, sandboxID string) error
}

// Service manages asynchronous, resumable, two-phase-committed checkpoints.
type Service struct {
	db              *store.Store
	blobs           blobstore.BlobStore
	keys            keys.KeyProvider
	keyProviderFunc func() (keys.KeyProvider, error)
	sandboxes       SandboxLookup
	images          ImageLookup
	freezer         snapshot.Freezer
	ownerLocker     OwnerLocker
	bus             *events.Bus
	runner          *jobs.Runner
	cipher          crypto.CipherID
	chunkCfg        chunker.Config
	zstdLevel       int
	parallelism     int
	globalSem       chan struct{}
	maxUploadBPS    int64
	maxReadBPS      int64
	maxRetries      int
	retryBaseDelay  time.Duration
	usernsSize      uint32
	logger          *slog.Logger
	faultHook       func(phase, sandboxID string) error
	watermarks      *manifest.WatermarkStore
	fileIndex       *snapshot.FileIndexStore
	sealer          *crypto.Sealer
	chunker         *chunker.Chunker
	compressor      *chunker.Compressor

	sbMu sync.Mutex
	sb   map[string]*sync.Mutex
}

// NewService validates opts and constructs a checkpoint Service.
func NewService(opts Options) (*Service, error) {
	if opts.DB == nil || opts.BlobStore == nil || opts.Sandboxes == nil {
		return nil, fmt.Errorf("%w: db, blobstore, and sandboxes are required", ErrInvalidRequest)
	}
	if opts.Keys == nil && opts.KeyProviderFunc == nil {
		return nil, fmt.Errorf("%w: keys provider or KeyProviderFunc is required", ErrInvalidRequest)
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
	zstdLevel := opts.ZstdLevel
	if zstdLevel == 0 {
		zstdLevel = chunker.DefaultZstdLevel
	}
	comp, err := chunker.NewCompressor(zstdLevel, chunkCfg.MaxSize)
	if err != nil {
		return nil, err
	}

	parallelism := opts.Parallelism
	if parallelism <= 0 {
		parallelism = defaultParallelism
	}
	maxJobs := opts.MaxConcurrentJobs
	if maxJobs <= 0 {
		maxJobs = defaultMaxConcurrentJobs
	}
	maxRetries := opts.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	} else if opts.MaxRetries == 0 {
		maxRetries = defaultMaxRetries
	}
	retryBase := opts.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = defaultRetryBaseDelay
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	wm, err := manifest.NewWatermarkStore(opts.DB)
	if err != nil {
		_ = comp.Close()
		return nil, err
	}
	fi, err := snapshot.NewFileIndexStore(opts.DB)
	if err != nil {
		_ = comp.Close()
		return nil, err
	}

	return &Service{
		db:              opts.DB,
		blobs:           opts.BlobStore,
		keys:            opts.Keys,
		keyProviderFunc: opts.KeyProviderFunc,
		sandboxes:       opts.Sandboxes,
		images:          opts.Images,
		freezer:         opts.Freezer,
		ownerLocker:     opts.OwnerLocker,
		bus:             opts.Bus,
		runner:          opts.Runner,
		cipher:          cipherID,
		chunkCfg:        chunkCfg,
		zstdLevel:       zstdLevel,
		parallelism:     parallelism,
		globalSem:       make(chan struct{}, maxJobs),
		maxUploadBPS:    opts.MaxUploadBPS,
		maxReadBPS:      opts.MaxReadBPS,
		maxRetries:      maxRetries,
		retryBaseDelay:  retryBase,
		usernsSize:      manifest.NormalizeUsernsSize(opts.UsernsSize),
		logger:          logger,
		faultHook:       opts.FaultHook,
		watermarks:      wm,
		fileIndex:       fi,
		sealer:          sealer,
		chunker:         ch,
		compressor:      comp,
		sb:              make(map[string]*sync.Mutex),
	}, nil
}

// Close releases internal compressor resources.
func (s *Service) Close() error {
	if s == nil || s.compressor == nil {
		return nil
	}
	return s.compressor.Close()
}

// RegisterJobHandlers registers checkpoint.create with runner before runner.Start.
func (s *Service) RegisterJobHandlers(runner *jobs.Runner) {
	if runner == nil {
		return
	}
	s.runner = runner
	runner.Register(JobKindCreate, s.runJob)
}

type jobPayload struct {
	SandboxID string        `json:"sandbox_id"`
	OwnerID   string        `json:"owner_id"`
	Request   CreateRequest `json:"request"`
}

// CreateAsync validates req, honors idempotencyKey, and queues a checkpoint.create job.
func (s *Service) CreateAsync(ctx context.Context, sandboxID string, req CreateRequest, idempotencyKey string) (jobs.Job, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return jobs.Job{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if _, err := req.NormalizeAndValidate(); err != nil {
		return jobs.Job{}, err
	}
	if s.runner == nil {
		return jobs.Job{}, fmt.Errorf("%w: job runner not configured", ErrUnavailable)
	}

	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return jobs.Job{}, fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return jobs.Job{}, err
	}
	switch sb.State {
	case sandbox.StateDeleted, sandbox.StateDeleting, sandbox.StateCold, sandbox.StateEvicting, sandbox.StateHydrating, sandbox.StateCreating:
		return jobs.Job{}, fmt.Errorf("%w: cannot checkpoint sandbox in state %q", ErrConflict, sb.State)
	}
	if req.Mode == snapshot.ModeConsistent && sb.State != sandbox.StateStopped && s.freezer == nil {
		return jobs.Job{}, fmt.Errorf("%w: consistent checkpoint requires cgroup freezer", ErrUnavailable)
	}

	payload := jobPayload{
		SandboxID: sb.ID,
		OwnerID:   sb.OwnerID,
		Request:   req,
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return jobs.Job{}, fmt.Errorf("checkpoint: marshal job payload: %w", err)
	}

	idemKey := strings.TrimSpace(idempotencyKey)
	if idemKey != "" {
		if len(idemKey) > 128 {
			return jobs.Job{}, fmt.Errorf("%w: idempotency key exceeds 128 bytes", ErrInvalidRequest)
		}
		reqHash := sha256Hex(rawPayload)
		var existingJobID, existingHash string
		qErr := s.db.DB().QueryRowContext(
			ctx,
			`SELECT job_id, request_hash FROM checkpoint_idempotency WHERE sandbox_id = ? AND idempotency_key = ?`,
			sb.ID, idemKey,
		).Scan(&existingJobID, &existingHash)
		if qErr == nil {
			if existingHash != reqHash {
				return jobs.Job{}, fmt.Errorf("%w: Idempotency-Key reused with different request payload", ErrConflict)
			}
			return s.runner.Get(ctx, existingJobID)
		}
		if !errors.Is(qErr, sql.ErrNoRows) {
			return jobs.Job{}, fmt.Errorf("checkpoint: lookup idempotency key: %w", qErr)
		}
	}

	job, err := s.runner.Submit(ctx, jobs.SubmitRequest{
		Kind:      JobKindCreate,
		OwnerID:   sb.OwnerID,
		SandboxID: sb.ID,
		Payload:   rawPayload,
	})
	if err != nil {
		return jobs.Job{}, err
	}

	if idemKey != "" {
		reqHash := sha256Hex(rawPayload)
		now := time.Now().UTC().UnixNano()
		_, _ = s.db.DB().ExecContext(
			ctx,
			`INSERT OR IGNORE INTO checkpoint_idempotency (sandbox_id, idempotency_key, request_hash, job_id, created_at)
			 VALUES (?, ?, ?, ?, ?)`,
			sb.ID, idemKey, reqHash, job.ID, now,
		)
	}
	return job, nil
}

// List returns committed checkpoints for sandboxID (optionally filtered by scope).
func (s *Service) List(ctx context.Context, sandboxID, scope string) ([]Checkpoint, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if _, err := s.sandboxes.Get(ctx, sandboxID); err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return nil, fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return nil, err
	}

	query := `SELECT id, sandbox_id, owner_id, seq, scope, kind, label, pinned, expires_at,
	                 manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
	                 base_image_digest, entry_count, bytes_raw, bytes_stored, status, created_at, completed_at
	          FROM checkpoints WHERE sandbox_id = ? AND status != 'deleting'`
	args := []any{sandboxID}
	if scope != "" {
		if err := manifest.ValidateScopeKind(manifest.ScopeKind(scope)); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		query += ` AND scope = ?`
		args = append(args, scope)
	}
	query += ` ORDER BY created_at DESC, scope ASC, seq DESC`

	rows, err := s.db.DB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("checkpoint: list checkpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make([]Checkpoint, 0)
	for rows.Next() {
		cp, scanErr := scanCheckpointRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, cp)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("checkpoint: iterate checkpoints: %w", err)
	}
	return out, nil
}

// Get returns a single checkpoint for (sandboxID, checkpointID).
func (s *Service) Get(ctx context.Context, sandboxID, checkpointID string) (Checkpoint, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if strings.TrimSpace(checkpointID) == "" {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint id required", ErrInvalidRequest)
	}

	row := s.db.DB().QueryRowContext(
		ctx,
		`SELECT id, sandbox_id, owner_id, seq, scope, kind, label, pinned, expires_at,
		        manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
		        base_image_digest, entry_count, bytes_raw, bytes_stored, status, created_at, completed_at
		 FROM checkpoints WHERE sandbox_id = ? AND id = ?`,
		sandboxID, checkpointID,
	)
	cp, err := scanCheckpointRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint %s", ErrNotFound, checkpointID)
	}
	if err != nil {
		return Checkpoint{}, err
	}
	if cp.Scope == manifest.ScopeSystem && cp.Status == "completed" && s.blobs != nil {
		if pm, pErr := s.loadPackageManifest(ctx, cp); pErr == nil {
			cp.PackageManifest = pm
		}
	}
	return cp, nil
}

func (s *Service) loadPackageManifest(ctx context.Context, cp Checkpoint) (*manifest.PackageManifest, error) {
	kp, err := s.resolveKeyProvider()
	if err != nil {
		return nil, err
	}

	unlock := s.rlockOwner(cp.OwnerID)
	defer unlock()
	sealedRoot, err := s.fetchBlobWithRetry(ctx, cp.OwnerID, cp.ManifestBlobID)
	if err != nil {
		return nil, err
	}
	rootKeyID, err := crypto.ExtractKeyID(sealedRoot)
	if err != nil {
		return nil, err
	}
	manKey, err := keys.ResolveKeyByID(ctx, kp, cp.OwnerID, keys.PurposeManifest, rootKeyID)
	if err != nil {
		return nil, err
	}
	defer manKey.Zeroize()
	root, _, err := manifest.OpenRoot(s.sealer, manKey, cp.OwnerID, cp.SandboxID, cp.Scope, cp.ManifestBlobID, cp.ManifestSHA256, sealedRoot)
	if err != nil {
		return nil, err
	}
	return root.PackageManifest, nil
}

type syncReporter struct {
	job jobs.Job
}

func (r *syncReporter) Job() jobs.Job { return r.job }
func (r *syncReporter) Progress(_ context.Context, pct int, msg string) error {
	r.job.ProgressPct = pct
	r.job.ProgressMsg = msg
	return nil
}

// CreateSync executes a synchronous checkpoint creation using the exact same
// two-phase commit pipeline and per-owner/per-sandbox locking as CreateAsync.
func (s *Service) CreateSync(ctx context.Context, sandboxID string, req CreateRequest) (CreateResult, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return CreateResult{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	scopes, err := req.NormalizeAndValidate()
	if err != nil {
		return CreateResult{}, err
	}
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return CreateResult{}, fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return CreateResult{}, err
	}
	switch sb.State {
	case sandbox.StateDeleted, sandbox.StateDeleting, sandbox.StateCold, sandbox.StateEvicting, sandbox.StateHydrating, sandbox.StateCreating:
		return CreateResult{}, fmt.Errorf("%w: cannot checkpoint sandbox in state %q", ErrConflict, sb.State)
	}
	if req.Mode == snapshot.ModeConsistent && sb.State != sandbox.StateStopped && s.freezer == nil {
		return CreateResult{}, fmt.Errorf("%w: consistent checkpoint requires cgroup freezer", ErrUnavailable)
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	rep := &syncReporter{
		job: jobs.Job{
			ID:        "sync_ckpt_" + hex.EncodeToString(rnd[:]),
			Kind:      JobKindCreate,
			OwnerID:   sb.OwnerID,
			SandboxID: sb.ID,
			Status:    jobs.StatusRunning,
		},
	}
	payload := jobPayload{
		SandboxID: sb.ID,
		OwnerID:   sb.OwnerID,
		Request:   req,
	}
	return s.executeCreate(ctx, payload, scopes, rep)
}

func (s *Service) runJob(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
	var payload jobPayload
	if err := json.Unmarshal(rep.Job().Payload, &payload); err != nil {
		return nil, fmt.Errorf("checkpoint: decode job payload: %w", err)
	}
	scopes, err := payload.Request.NormalizeAndValidate()
	if err != nil {
		return nil, err
	}
	result, err := s.executeCreate(ctx, payload, scopes, rep)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("checkpoint: marshal result: %w", err)
	}
	return raw, nil
}

func (s *Service) executeCreate(ctx context.Context, payload jobPayload, scopes []manifest.ScopeKind, rep jobs.Reporter) (CreateResult, error) {
	// Global concurrency cap across sandboxes.
	select {
	case s.globalSem <- struct{}{}:
		defer func() { <-s.globalSem }()
	case <-ctx.Done():
		return CreateResult{}, ctx.Err()
	}

	unlockOwner := s.rlockOwner(payload.OwnerID)
	defer unlockOwner()

	unlock := s.lockSandbox(payload.SandboxID)
	defer unlock()
	defer func() {
		_, _ = s.db.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM inflight_run_chunks WHERE job_id = ?`, rep.Job().ID)
	}()

	sb, err := s.sandboxes.Get(ctx, payload.SandboxID)
	if err != nil {
		return CreateResult{}, err
	}
	sbDir, err := s.sandboxes.SandboxDir(sb.ID)
	if err != nil {
		return CreateResult{}, err
	}

	kp, err := s.resolveKeyProvider()
	if err != nil {
		return CreateResult{}, err
	}
	encKey, err := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeEnc, 0)
	if err != nil {
		return CreateResult{}, fmt.Errorf("checkpoint: derive enc key: %w", err)
	}
	defer encKey.Zeroize()
	idKey, err := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, 0)
	if err != nil {
		return CreateResult{}, fmt.Errorf("checkpoint: derive id key: %w", err)
	}
	defer idKey.Zeroize()
	manKey, err := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeManifest, 0)
	if err != nil {
		return CreateResult{}, fmt.Errorf("checkpoint: derive manifest key: %w", err)
	}
	defer manKey.Zeroize()

	var result CreateResult
	totalScopes := len(scopes)
	for i, scope := range scopes {
		basePct := (i * 100) / totalScopes
		spanPct := 100 / totalScopes
		cp, upChunks, dedupChunks, upBytes, sErr := s.runScopeCheckpoint(
			ctx, rep, sb, sbDir, scope, payload.Request, encKey, idKey, manKey, basePct, spanPct,
		)
		if sErr != nil {
			return CreateResult{}, sErr
		}
		result.Checkpoints = append(result.Checkpoints, cp)
		result.ChunksUploaded += upChunks
		result.ChunksDeduped += dedupChunks
		result.BytesUploaded += upBytes
	}

	if _, pErr := s.pruneSandboxLocked(ctx, sb, rep.Job().ID); pErr != nil {
		s.logger.Warn("auto-retention prune failed after checkpoint commit",
			slog.String("sandbox_id", sb.ID),
			slog.String("job_id", rep.Job().ID),
			slog.String("error", pErr.Error()),
		)
	}

	_ = rep.Progress(ctx, 100, "completed")
	return result, nil
}

type pendingChunk struct {
	id     string
	sealed []byte
}

func (s *Service) runScopeCheckpoint(
	ctx context.Context,
	rep jobs.Reporter,
	sb *sandbox.Sandbox,
	sbDir string,
	scope manifest.ScopeKind,
	req CreateRequest,
	encKey, idKey, manKey keys.DerivedKey,
	basePct, spanPct int,
) (Checkpoint, int64, int64, int64, error) {
	jobID := rep.Job().ID
	ckptID, existingPhase, err := s.initOrLoadRun(ctx, jobID, sb, scope, req)
	if err != nil {
		return Checkpoint{}, 0, 0, 0, err
	}
	if existingPhase == PhaseCompleted {
		cp, gErr := s.Get(ctx, sb.ID, ckptID)
		if gErr == nil {
			return cp, 0, 0, 0, nil
		}
	}

	s.emitEvent(ctx, events.EventCheckpointStarted, sb.OwnerID, sb.ID, jobID, map[string]any{
		"checkpoint_id": ckptID,
		"scope":         scope,
		"mode":          req.Mode,
	})
	_ = rep.Progress(ctx, basePct+spanPct/10, fmt.Sprintf("scanning %s", scope))

	failScope := func(err error) (Checkpoint, int64, int64, int64, error) {
		_ = s.updateRunPhase(context.WithoutCancel(ctx), jobID, scope, PhaseFailed, err.Error())
		code := "checkpoint_failed"
		if blobstore.IsQuotaExceeded(err) {
			code = "quota_exceeded"
			err = fmt.Errorf("%w: %w", ErrQuotaExceeded, err)
		}
		s.emitEvent(context.WithoutCancel(ctx), events.EventCheckpointFailed, sb.OwnerID, sb.ID, jobID, map[string]any{
			"checkpoint_id": ckptID,
			"scope":         scope,
			"reason":        code,
			"error":         err.Error(),
		})
		return Checkpoint{}, 0, 0, 0, err
	}

	if err := s.fault(PhaseScan, sb.ID); err != nil {
		return failScope(err)
	}

	// Determine next monotonic seq and parent hash for (sandbox_id, scope).
	var seq uint64 = 1
	var parentHash string
	wm, wmErr := s.watermarks.Get(ctx, sb.ID, scope)
	if wmErr == nil {
		seq = wm.HighestSeq + 1
		parentHash = wm.ManifestHash
	} else if !errors.Is(wmErr, sql.ErrNoRows) {
		return failScope(wmErr)
	}

	var baseImageDigest string
	var layers []string
	var pkgManifest *manifest.PackageManifest
	if scope == manifest.ScopeSystem {
		baseImageDigest = sb.Image
		if s.images != nil {
			if im, iErr := s.images.Resolve(ctx, sb.Image); iErr == nil {
				baseImageDigest = im.BaseDigest
				layers = im.Layers
			}
		}
		pkgManifest = s.extractSystemPackageManifest(ctx, sb, sbDir)
	}

	// Upload pipeline state with bounded memory (pending batch <= 16 chunks / 16 MiB).
	referenced := make(map[string]int64)
	seenInRun := make(map[string]struct{})
	cachedFromIndex := make(map[string]struct{})
	var pending []pendingChunk
	var pendingBytes int64
	var uploadedChunks, dedupedChunks, uploadedBytes int64
	var uploadLimiter = newBandwidthLimiter(s.maxUploadBPS)

	flushPending := func() error {
		if len(pending) == 0 {
			return nil
		}
		up, dedup, upBytes, fErr := s.flushChunkBatch(ctx, jobID, sb.OwnerID, pending, referenced, uploadLimiter)
		uploadedChunks += up
		dedupedChunks += dedup
		uploadedBytes += upBytes
		pending = pending[:0]
		pendingBytes = 0
		return fErr
	}

	queueSealedChunk := func(chunkID string, sealed []byte) error {
		if _, seen := seenInRun[chunkID]; seen {
			return nil
		}
		seenInRun[chunkID] = struct{}{}
		pending = append(pending, pendingChunk{id: chunkID, sealed: sealed})
		pendingBytes += int64(len(sealed))
		if len(pending) >= maxUploadBatchCount || pendingBytes >= maxUploadBatchBytes {
			if err := s.fault(PhaseUpload, sb.ID); err != nil {
				return err
			}
			return flushPending()
		}
		return nil
	}

	scanStartedAt := time.Now().UTC()
	mw, err := manifest.NewWriter(manifest.WriterConfig{
		SandboxID:          sb.ID,
		OwnerID:            sb.OwnerID,
		Kind:               scope,
		Seq:                seq,
		ParentManifestHash: parentHash,
		CreatedAt:          scanStartedAt,
		BaseImageDigest:    baseImageDigest,
		Layers:             layers,
		PackageManifest:    pkgManifest,
		Sealer:             s.sealer,
		Compressor:         s.compressor,
		ManifestKey:        manKey,
		IDKey:              idKey,
		EmitChunk: func(ctx context.Context, chunkID string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
			referenced[chunkID] = int64(len(sealed))
			up, dedup, upB, putErr := s.putSingleChecked(ctx, jobID, sb.OwnerID, chunkID, sealed, uploadLimiter)
			uploadedChunks += up
			dedupedChunks += dedup
			uploadedBytes += upB
			return putErr
		},
	})
	if err != nil {
		return failScope(err)
	}

	scanMode := req.Mode
	if scanMode == snapshot.ModeConsistent && sb.State == sandbox.StateStopped {
		// Stopped sandboxes have no running processes or cgroup scope; syncfs ensures disk consistency.
		scanMode = snapshot.ModeBestEffort
	}

	var entriesScanned uint64
	scanReq := &snapshot.ScanRequest{
		SandboxID:      sb.ID,
		OwnerID:        sb.OwnerID,
		Kind:           scope,
		SandboxDir:     sbDir,
		UIDBase:        sb.UsernsUIDBase,
		NamespaceSize:  s.usernsSize,
		Mode:           scanMode,
		Freezer:        s.freezer,
		ForceRehash:    req.ForceRehash,
		FullVerify:     req.FullVerify,
		SyncBeforeScan: sb.State == sandbox.StateStopped,
		Excludes:       req.Excludes,
		MaxReadBPS:     s.maxReadBPS,
		Chunker:        s.chunker,
		Compressor:     s.compressor,
		Sealer:         s.sealer,
		EncKey:         encKey,
		IDKey:          idKey,
		Index:          s.fileIndex,
		Logger:         s.logger,
		OnDataChunk: func(_ context.Context, chunkID string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
			return queueSealedChunk(chunkID, sealed)
		},
		OnEntry: func(ctx context.Context, entry manifest.Entry) error {
			// Ensure referenced extents from cache hits are also tracked in chunk_refs.
			if entry.Kind == manifest.KindFile {
				for _, ext := range entry.Extents {
					for _, ch := range ext.Chunks {
						if _, ok := referenced[ch.ChunkID]; !ok {
							referenced[ch.ChunkID] = int64(ch.PlaintextLen)
						}
						if _, queued := seenInRun[ch.ChunkID]; !queued {
							cachedFromIndex[ch.ChunkID] = struct{}{}
						}
					}
				}
			}
			entriesScanned++
			if entriesScanned%1000 == 0 {
				_ = rep.Progress(ctx, basePct+(spanPct*50)/100, fmt.Sprintf("scanned %d entries (%s)", entriesScanned, scope))
				s.emitEvent(ctx, events.EventCheckpointProgress, sb.OwnerID, sb.ID, jobID, map[string]any{
					"checkpoint_id": ckptID,
					"scope":         scope,
					"entries":       entriesScanned,
				})
			}
			return mw.WriteEntry(ctx, entry)
		},
		OnAnomaly: func(aCtx context.Context, kind string, _ []byte, detail string) {
			s.emitEvent(aCtx, events.EventCheckpointAnomaly, sb.OwnerID, sb.ID, jobID, map[string]any{
				"checkpoint_id": ckptID,
				"scope":         scope,
				"anomaly":       kind,
				"detail":        detail,
			})
		},
	}

	_ = s.updateRunPhase(ctx, jobID, scope, PhaseScan, "")
	if err := s.fault(PhaseScan, sb.ID); err != nil {
		return failScope(err)
	}
	scanStats, scanErr := snapshot.Scan(ctx, scanReq)
	if scanErr != nil {
		return failScope(scanErr)
	}

	_ = s.updateRunPhase(ctx, jobID, scope, PhaseUpload, "")
	if err := s.fault(PhaseUpload, sb.ID); err != nil {
		return failScope(err)
	}
	if err := flushPending(); err != nil {
		return failScope(err)
	}
	_ = rep.Progress(ctx, basePct+(spanPct*80)/100, fmt.Sprintf("uploading %s manifest", scope))

	_ = s.updateRunPhase(ctx, jobID, scope, PhaseManifestUpload, "")
	if err := s.fault(PhaseManifestUpload, sb.ID); err != nil {
		return failScope(err)
	}
	root, sealedRoot, rootBlobID, rootSHA256, err := mw.Finalize(ctx)
	if err != nil {
		return failScope(err)
	}
	referenced[rootBlobID] = int64(len(sealedRoot))
	up, dedup, upB, err := s.putSingleChecked(ctx, jobID, sb.OwnerID, rootBlobID, sealedRoot, uploadLimiter)
	if err != nil {
		return failScope(err)
	}
	uploadedChunks += up
	dedupedChunks += dedup
	uploadedBytes += upB

	// Record any index-cached chunks into inflight_run_chunks so GC never sweeps them before commit.
	if len(cachedFromIndex) > 0 {
		cachedBatch := make([]chunkSizeRecord, 0, len(cachedFromIndex))
		for id := range cachedFromIndex {
			cachedBatch = append(cachedBatch, chunkSizeRecord{id: id, sizeBytes: referenced[id]})
		}
		if rErr := s.recordInflightAndSeenChunks(ctx, jobID, sb.OwnerID, cachedBatch); rErr != nil {
			return failScope(rErr)
		}
	}

	// Two-phase verification: confirm every referenced chunk + manifest + root exists in BlobStore.
	if err := s.verifyAllReferencedExist(ctx, sb.OwnerID, referenced); err != nil {
		return failScope(err)
	}
	for id := range cachedFromIndex {
		if _, queued := seenInRun[id]; !queued {
			dedupedChunks++
		}
	}

	_ = s.updateRunPhase(ctx, jobID, scope, PhaseCommit, "")
	if err := s.fault(PhaseCommit, sb.ID); err != nil {
		return failScope(err)
	}

	var bytesStored int64
	for _, sz := range referenced {
		bytesStored += sz
	}

	now := time.Now().UTC()
	nowNs := now.UnixNano()
	cp := Checkpoint{
		ID:                 ckptID,
		SandboxID:          sb.ID,
		OwnerID:            sb.OwnerID,
		Seq:                seq,
		Scope:              scope,
		Kind:               req.Kind,
		Label:              req.Label,
		ManifestBlobID:     rootBlobID,
		ManifestSHA256:     rootSHA256,
		ParentManifestHash: parentHash,
		TreeSummaryHash:    root.TreeSummaryHash,
		BaseImageDigest:    baseImageDigest,
		EntryCount:         root.EntryCount,
		BytesRaw:           int64(root.TotalDataBytes), //nolint:gosec // bounded <= MaxTotalBytes
		BytesStored:        bytesStored,
		Status:             "completed",
		CreatedAt:          scanStartedAt,
		CompletedAt:        &now,
	}

	// Phase 2 atomic commit in SQLite: watermark + checkpoints + chunk_refs + sandbox + run state.
	if err := s.commitCheckpointTx(ctx, jobID, cp, referenced, uploadedChunks, dedupedChunks, nowNs); err != nil {
		return failScope(err)
	}

	// Persist local file index updates only after checkpoint commit is durable.
	if err := s.fileIndex.ApplyBatch(ctx, sb.ID, scope, scanStats.IndexBatch); err != nil {
		s.logger.Warn("checkpoint committed but file index update failed",
			slog.String("sandbox_id", sb.ID),
			slog.String("scope", string(scope)),
			slog.String("error", err.Error()),
		)
	}

	s.emitEvent(ctx, events.EventCheckpointCompleted, sb.OwnerID, sb.ID, jobID, map[string]any{
		"checkpoint_id":   cp.ID,
		"scope":           cp.Scope,
		"seq":             cp.Seq,
		"bytes_raw":       cp.BytesRaw,
		"bytes_stored":    cp.BytesStored,
		"chunks_uploaded": uploadedChunks,
		"chunks_deduped":  dedupedChunks,
		"bytes_uploaded":  uploadedBytes,
	})
	return cp, uploadedChunks, dedupedChunks, uploadedBytes, nil
}

func (s *Service) flushChunkBatch(
	ctx context.Context,
	jobID, ownerID string,
	batch []pendingChunk,
	referenced map[string]int64,
	limiter *bandwidthLimiter,
) (uploaded, deduped, bytesUploaded int64, err error) {
	ids := make([]string, len(batch))
	byID := make(map[string][]byte, len(batch))
	recs := make([]chunkSizeRecord, len(batch))
	for i, item := range batch {
		ids[i] = item.id
		byID[item.id] = item.sealed
		sz := int64(len(item.sealed))
		referenced[item.id] = sz
		recs[i] = chunkSizeRecord{id: item.id, sizeBytes: sz}
	}

	// Record chunks in SQLite BEFORE BlobStore upload/check so GC always sees them protected.
	if recErr := s.recordInflightAndSeenChunks(ctx, jobID, ownerID, recs); recErr != nil {
		return 0, 0, 0, recErr
	}

	missing, err := s.checkWithRetry(ctx, ownerID, ids)
	if err != nil {
		return 0, 0, 0, err
	}
	deduped = int64(len(batch) - len(missing))
	if len(missing) == 0 {
		return 0, deduped, 0, nil
	}

	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan string, len(missing))
	for _, id := range missing {
		ch <- id
	}
	close(ch)

	var upCount, upBytes atomic.Int64
	var firstErr error
	var errOnce sync.Once
	var wg sync.WaitGroup

	workers := min(s.parallelism, len(missing))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range ch {
				if workCtx.Err() != nil {
					return
				}
				sealed := byID[id]
				if putErr := s.putWithPolicy(workCtx, ownerID, id, sealed, limiter); putErr != nil {
					errOnce.Do(func() {
						firstErr = putErr
						cancel()
					})
					return
				}
				upCount.Add(1)
				upBytes.Add(int64(len(sealed)))
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return upCount.Load(), deduped, upBytes.Load(), firstErr
	}
	return upCount.Load(), deduped, upBytes.Load(), nil
}

func (s *Service) putSingleChecked(
	ctx context.Context,
	jobID, ownerID, chunkID string,
	sealed []byte,
	limiter *bandwidthLimiter,
) (uploaded, deduped, bytesUploaded int64, err error) {
	if recErr := s.recordInflightAndSeenChunks(ctx, jobID, ownerID, []chunkSizeRecord{{
		id:        chunkID,
		sizeBytes: int64(len(sealed)),
	}}); recErr != nil {
		return 0, 0, 0, recErr
	}
	missing, err := s.checkWithRetry(ctx, ownerID, []string{chunkID})
	if err != nil {
		return 0, 0, 0, err
	}
	if len(missing) == 0 {
		return 0, 1, 0, nil
	}
	if err := s.putWithPolicy(ctx, ownerID, chunkID, sealed, limiter); err != nil {
		return 0, 0, 0, err
	}
	return 1, 0, int64(len(sealed)), nil
}

func (s *Service) checkWithRetry(ctx context.Context, ownerID string, ids []string) ([]string, error) {
	var missing []string
	err := s.withRetry(ctx, func() error {
		var cErr error
		missing, cErr = s.blobs.Check(ctx, ownerID, ids)
		return cErr
	})
	return missing, err
}

func (s *Service) putWithPolicy(ctx context.Context, ownerID, chunkID string, sealed []byte, limiter *bandwidthLimiter) error {
	return s.withRetry(ctx, func() error {
		if limiter != nil {
			if err := limiter.Wait(ctx, int64(len(sealed))); err != nil {
				return err
			}
		}
		// Wrap sealed chunk in seekable *bytes.Reader so HTTPClient retries work cleanly.
		return s.blobs.Put(ctx, ownerID, chunkID, bytes.NewReader(sealed), int64(len(sealed)))
	})
}

func (s *Service) verifyAllReferencedExist(ctx context.Context, ownerID string, referenced map[string]int64) error {
	if len(referenced) == 0 {
		return nil
	}
	allIDs := make([]string, 0, len(referenced))
	for id := range referenced {
		allIDs = append(allIDs, id)
	}
	sort.Strings(allIDs)

	for start := 0; start < len(allIDs); start += blobstore.MaxCheckBatch {
		end := min(start+blobstore.MaxCheckBatch, len(allIDs))
		missing, err := s.checkWithRetry(ctx, ownerID, allIDs[start:end])
		if err != nil {
			return fmt.Errorf("checkpoint: two-phase verify blobs: %w", err)
		}
		if len(missing) > 0 {
			return fmt.Errorf("checkpoint: two-phase abort, %d referenced blobs missing before commit", len(missing))
		}
	}
	return nil
}

func (s *Service) commitCheckpointTx(
	ctx context.Context,
	jobID string,
	cp Checkpoint,
	referenced map[string]int64,
	upChunks, dedupChunks int64,
	nowNs int64,
) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		// Advance watermark inside the same transaction for strict atomicity.
		var curSeq int64
		var curHash string
		err := tx.QueryRowContext(
			ctx,
			`SELECT highest_seq, manifest_hash FROM manifest_watermarks WHERE sandbox_id = ? AND kind = ?`,
			cp.SandboxID, string(cp.Scope),
		).Scan(&curSeq, &curHash)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			if _, iErr := tx.ExecContext(
				ctx,
				`INSERT INTO manifest_watermarks (sandbox_id, kind, highest_seq, manifest_hash, updated_at) VALUES (?, ?, ?, ?, ?)`,
				cp.SandboxID, string(cp.Scope), int64(cp.Seq), cp.ManifestSHA256, nowNs, //nolint:gosec // seq >= 1
			); iErr != nil {
				return iErr
			}
		case err != nil:
			return err
		default:
			if cp.Seq <= uint64(curSeq) || (cp.ParentManifestHash != "" && cp.ParentManifestHash != curHash) { //nolint:gosec // curSeq >= 1
				return fmt.Errorf("%w: concurrent checkpoint sequence conflict", ErrConflict)
			}
			if _, uErr := tx.ExecContext(
				ctx,
				`UPDATE manifest_watermarks SET highest_seq = ?, manifest_hash = ?, updated_at = ? WHERE sandbox_id = ? AND kind = ?`,
				int64(cp.Seq), cp.ManifestSHA256, nowNs, cp.SandboxID, string(cp.Scope), //nolint:gosec // seq >= 1
			); uErr != nil {
				return uErr
			}
		}

		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO checkpoints (
				id, sandbox_id, owner_id, seq, scope, kind, label, pinned, expires_at,
				manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
				base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json,
				created_at, completed_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', ?, ?)`,
			cp.ID, cp.SandboxID, cp.OwnerID, int64(cp.Seq), string(cp.Scope), cp.Kind, cp.Label, //nolint:gosec // seq >= 1
			cp.ManifestBlobID, cp.ManifestSHA256, cp.ParentManifestHash, cp.TreeSummaryHash,
			cp.BaseImageDigest, int64(cp.EntryCount), cp.BytesRaw, cp.BytesStored, cp.Status, //nolint:gosec // entryCount <= 2M
			nowNs, nowNs,
		); err != nil {
			return fmt.Errorf("checkpoint: insert checkpoints row: %w", err)
		}

		stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO chunk_refs (owner_id, chunk_id, checkpoint_id, size_bytes, created_at) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()
		chunkStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO chunks (owner_id, chunk_id, size_bytes, first_seen_at, last_seen_at, first_unreferenced_at)
			VALUES (?, ?, ?, ?, ?, NULL)
			ON CONFLICT(owner_id, chunk_id) DO UPDATE SET
				size_bytes = CASE WHEN excluded.size_bytes > 0 THEN excluded.size_bytes ELSE chunks.size_bytes END,
				last_seen_at = excluded.last_seen_at,
				first_unreferenced_at = NULL`)
		if err != nil {
			return err
		}
		defer func() { _ = chunkStmt.Close() }()
		for chunkID, sz := range referenced {
			if _, err := stmt.ExecContext(ctx, cp.OwnerID, chunkID, cp.ID, sz, nowNs); err != nil {
				return fmt.Errorf("checkpoint: insert chunk_ref %s: %w", chunkID, err)
			}
			if _, err := chunkStmt.ExecContext(ctx, cp.OwnerID, chunkID, sz, nowNs, nowNs); err != nil {
				return fmt.Errorf("checkpoint: upsert chunk %s: %w", chunkID, err)
			}
		}

		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO owner_gc_state (owner_id, generation, updated_at)
			 VALUES (?, 1, ?)
			 ON CONFLICT(owner_id) DO UPDATE SET generation = generation + 1, updated_at = excluded.updated_at`,
			cp.OwnerID, nowNs,
		); err != nil {
			return fmt.Errorf("checkpoint: increment owner gc generation: %w", err)
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE sandboxes SET last_checkpoint_id = ?, updated_at = ? WHERE id = ?`,
			cp.ID, nowNs, cp.SandboxID,
		); err != nil {
			return err
		}

		if _, err := tx.ExecContext(
			ctx,
			`UPDATE checkpoint_runs
			 SET phase = ?, seq = ?, parent_manifest_hash = ?, manifest_blob_id = ?, manifest_sha256 = ?,
			     tree_summary_hash = ?, bytes_raw = ?, bytes_stored = ?, chunks_uploaded = ?, chunks_deduped = ?,
			     error_msg = '', updated_at = ?
			 WHERE job_id = ? AND scope = ?`,
			PhaseCompleted, int64(cp.Seq), cp.ParentManifestHash, cp.ManifestBlobID, cp.ManifestSHA256, //nolint:gosec // seq >= 1
			cp.TreeSummaryHash, cp.BytesRaw, cp.BytesStored, upChunks, dedupChunks, nowNs, jobID, string(cp.Scope),
		); err != nil {
			return err
		}
		return nil
	})
}

func (s *Service) initOrLoadRun(
	ctx context.Context,
	jobID string,
	sb *sandbox.Sandbox,
	scope manifest.ScopeKind,
	req CreateRequest,
) (checkpointID, phase string, err error) {
	err = s.db.DB().QueryRowContext(
		ctx,
		`SELECT checkpoint_id, phase FROM checkpoint_runs WHERE job_id = ? AND scope = ?`,
		jobID, string(scope),
	).Scan(&checkpointID, &phase)
	if err == nil {
		return checkpointID, phase, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", err
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	checkpointID = "ckpt_" + hex.EncodeToString(rnd[:])
	now := time.Now().UTC().UnixNano()
	if _, err := s.db.DB().ExecContext(
		ctx,
		`INSERT INTO checkpoint_runs (
			job_id, scope, sandbox_id, owner_id, kind, label, mode, phase, checkpoint_id, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		jobID, string(scope), sb.ID, sb.OwnerID, req.Kind, req.Label, string(req.Mode), PhaseScan, checkpointID, now,
	); err != nil {
		return "", "", fmt.Errorf("checkpoint: create run row: %w", err)
	}
	return checkpointID, PhaseScan, nil
}

func (s *Service) updateRunPhase(ctx context.Context, jobID string, scope manifest.ScopeKind, phase, errMsg string) error {
	_, err := s.db.DB().ExecContext(
		ctx,
		`UPDATE checkpoint_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE job_id = ? AND scope = ?`,
		phase, errMsg, time.Now().UTC().UnixNano(), jobID, string(scope),
	)
	return err
}

func (s *Service) withRetry(ctx context.Context, fn func() error) error {
	var lastErr error
	for attempt := 0; attempt <= s.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if attempt > 0 {
			delay := retryDelayWithJitter(s.retryBaseDelay, attempt-1)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		err := fn()
		if err == nil {
			return nil
		}
		lastErr = err
		if !blobstore.IsRetryable(err) || blobstore.IsQuotaExceeded(err) || ctx.Err() != nil {
			return err
		}
	}
	return lastErr
}

func (s *Service) resolveKeyProvider() (keys.KeyProvider, error) {
	if s.keys != nil {
		return s.keys, nil
	}
	if s.keyProviderFunc != nil {
		kp, err := s.keyProviderFunc()
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return kp, nil
	}
	return nil, fmt.Errorf("%w: key provider not configured", ErrUnavailable)
}

// VerifyFileExtents re-chunks f with ownerID's PurposeID key and verifies content equivalence
// against the checkpoint index extents when file stat anchors (e.g. inode or ctime) differ.
func (s *Service) VerifyFileExtents(ctx context.Context, ownerID string, f *os.File, fileSize int64, expected []manifest.Extent) (bool, error) {
	kp, err := s.resolveKeyProvider()
	if err != nil {
		return false, err
	}
	idKey, err := kp.GetOwnerKey(ctx, ownerID, keys.PurposeID, 0)
	if err != nil {
		return false, fmt.Errorf("derive id key: %w", err)
	}
	defer idKey.Zeroize()
	return snapshot.VerifyFileExtents(ctx, f, fileSize, s.chunkCfg, idKey, expected)
}

func (s *Service) lockSandbox(sandboxID string) func() {
	s.sbMu.Lock()
	l, ok := s.sb[sandboxID]
	if !ok {
		l = &sync.Mutex{}
		s.sb[sandboxID] = l
	}
	s.sbMu.Unlock()
	l.Lock()
	return l.Unlock
}

func (s *Service) rlockOwner(ownerID string) func() {
	if s.ownerLocker == nil || ownerID == "" {
		return func() {}
	}
	return s.ownerLocker.RLockOwner(ownerID)
}

type chunkSizeRecord struct {
	id        string
	sizeBytes int64
}

func (s *Service) recordInflightAndSeenChunks(ctx context.Context, jobID, ownerID string, recs []chunkSizeRecord) error {
	if len(recs) == 0 {
		return nil
	}
	nowNs := time.Now().UTC().UnixNano()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		inStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO inflight_run_chunks (job_id, owner_id, chunk_id, size_bytes, created_at)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(job_id, owner_id, chunk_id) DO UPDATE SET
				size_bytes = CASE WHEN excluded.size_bytes > 0 THEN excluded.size_bytes ELSE inflight_run_chunks.size_bytes END`)
		if err != nil {
			return err
		}
		defer func() { _ = inStmt.Close() }()

		chStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO chunks (owner_id, chunk_id, size_bytes, first_seen_at, last_seen_at, first_unreferenced_at)
			VALUES (?, ?, ?, ?, ?, NULL)
			ON CONFLICT(owner_id, chunk_id) DO UPDATE SET
				size_bytes = CASE WHEN excluded.size_bytes > 0 THEN excluded.size_bytes ELSE chunks.size_bytes END,
				last_seen_at = excluded.last_seen_at,
				first_unreferenced_at = NULL`)
		if err != nil {
			return err
		}
		defer func() { _ = chStmt.Close() }()

		for _, r := range recs {
			if _, err := inStmt.ExecContext(ctx, jobID, ownerID, r.id, r.sizeBytes, nowNs); err != nil {
				return fmt.Errorf("checkpoint: record inflight chunk %s: %w", r.id, err)
			}
			if _, err := chStmt.ExecContext(ctx, ownerID, r.id, r.sizeBytes, nowNs, nowNs); err != nil {
				return fmt.Errorf("checkpoint: record chunk %s: %w", r.id, err)
			}
		}
		return nil
	})
}

func (s *Service) fault(phase, sandboxID string) error {
	if s.faultHook != nil {
		return s.faultHook(phase, sandboxID)
	}
	return nil
}

func (s *Service) emitEvent(ctx context.Context, evType, ownerID, sandboxID, jobID string, payload map[string]any) {
	if s.bus == nil {
		return
	}
	raw, _ := json.Marshal(payload)
	_, _ = s.bus.Publish(ctx, events.Event{
		Type:      evType,
		OwnerID:   ownerID,
		SandboxID: sandboxID,
		JobID:     jobID,
		Payload:   raw,
	})
}

func scanCheckpointRow(scanner interface{ Scan(...any) error }) (Checkpoint, error) {
	var (
		cp          Checkpoint
		seq         int64
		scope       string
		pinned      int
		expiresAtNs sql.NullInt64
		entryCount  int64
		createdNs   int64
		completedNs sql.NullInt64
	)
	if err := scanner.Scan(
		&cp.ID, &cp.SandboxID, &cp.OwnerID, &seq, &scope, &cp.Kind, &cp.Label, &pinned, &expiresAtNs,
		&cp.ManifestBlobID, &cp.ManifestSHA256, &cp.ParentManifestHash, &cp.TreeSummaryHash,
		&cp.BaseImageDigest, &entryCount, &cp.BytesRaw, &cp.BytesStored, &cp.Status, &createdNs, &completedNs,
	); err != nil {
		return Checkpoint{}, err
	}
	cp.Seq = uint64(max(0, seq)) //nolint:gosec // clamped non-negative
	cp.Scope = manifest.ScopeKind(scope)
	cp.Pinned = pinned != 0
	cp.EntryCount = uint64(max(0, entryCount)) //nolint:gosec // clamped non-negative
	cp.CreatedAt = time.Unix(0, createdNs).UTC()
	if expiresAtNs.Valid {
		t := time.Unix(0, expiresAtNs.Int64).UTC()
		cp.ExpiresAt = &t
	}
	if completedNs.Valid {
		t := time.Unix(0, completedNs.Int64).UTC()
		cp.CompletedAt = &t
	}
	return cp, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func retryDelayWithJitter(base time.Duration, attempt int) time.Duration {
	if attempt > 6 {
		attempt = 6
	}
	delay := base << attempt
	if delay > 5*time.Second {
		delay = 5 * time.Second
	}
	var rnd [4]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return delay
	}
	half := uint64(delay / 2)
	if half == 0 {
		return delay
	}
	jitter := time.Duration(uint64(rnd[0])<<8|uint64(rnd[1])) % time.Duration(half) //nolint:gosec // half <= 2.5s
	return delay + jitter
}

type bandwidthLimiter struct {
	bps    int64
	mu     sync.Mutex
	tokens float64
	burst  float64
	last   time.Time
}

func newBandwidthLimiter(bps int64) *bandwidthLimiter {
	if bps <= 0 {
		return nil
	}
	burst := float64(bps)
	if burst < 1024*1024 {
		burst = 1024 * 1024
	}
	return &bandwidthLimiter{bps: bps, tokens: burst, burst: burst, last: time.Now()}
}

func (l *bandwidthLimiter) Wait(ctx context.Context, n int64) error {
	if l == nil || n <= 0 {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		now := time.Now()
		if elapsed := now.Sub(l.last).Seconds(); elapsed > 0 {
			l.tokens += elapsed * float64(l.bps)
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
			l.last = now
		}
		need := float64(n)
		if l.tokens >= need || (need > l.burst && l.tokens > 0) {
			l.tokens -= need
			l.mu.Unlock()
			return nil
		}
		waitSec := (need - l.tokens) / float64(l.bps)
		l.mu.Unlock()
		waitDur := max(time.Duration(waitSec*float64(time.Second)), time.Millisecond)
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
