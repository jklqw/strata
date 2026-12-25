package clone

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
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/host"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

const (
	phaseValidating = "validating"
	phaseAllocated  = "allocated"
	phaseSealing    = "sealing"
	phaseCommitted  = "committed"
	phaseFailed     = "failed"

	checkBatchSize = 1000
	refKindClone   = "clone_job"
)

// Options configures the checkpoint clone Service.
type Options struct {
	DB              *store.Store
	Config          *config.Config
	BlobStore       blobstore.BlobStore
	Keys            keys.KeyProvider
	KeyProviderFunc func() (keys.KeyProvider, error)
	Sandboxes       *sandbox.Manager
	OwnerLocker     OwnerLocker
	Capacity        CapacityChecker
	Bus             *events.Bus
	Runner          *jobs.Runner
	Cipher          crypto.CipherID
	ZstdLevel       int
	Logger          *slog.Logger
	Now             func() time.Time
	FaultHook       func(phase, jobID string) error
}

// Service implements same-owner sandbox cloning via manifest re-sealing (ADR-0016).
type Service struct {
	db              *store.Store
	cfg             *config.Config
	blobs           blobstore.BlobStore
	keys            keys.KeyProvider
	keyProviderFunc func() (keys.KeyProvider, error)
	sandboxes       *sandbox.Manager
	ownerLocker     OwnerLocker
	capacity        CapacityChecker
	bus             *events.Bus
	runner          *jobs.Runner
	sealer          *crypto.Sealer
	compressor      *chunker.Compressor
	logger          *slog.Logger
	now             func() time.Time
	faultHook       func(phase, jobID string) error

	keyMu sync.Mutex
}

type clonePayload struct {
	SourceSandboxID string  `json:"source_sandbox_id"`
	Request         Request `json:"request"`
}

type sourceCheckpoint struct {
	ID                 string
	SandboxID          string
	OwnerID            string
	Seq                uint64
	Scope              manifest.ScopeKind
	Kind               string
	ManifestBlobID     string
	ManifestSHA256     string
	ParentManifestHash string
	TreeSummaryHash    string
	BaseImageDigest    string
	EntryCount         uint64
	BytesRaw           int64
}

type preparedScopeClone struct {
	src            sourceCheckpoint
	newCkptID      string
	root           manifest.Root
	sealedRoot     []byte
	rootBlobID     string
	rootSHA256     string
	referenced     map[string]int64
	dataChunkCount int
	manifestBytes  int64
}

// NewService constructs a validated clone Service.
func NewService(opts Options) (*Service, error) {
	if opts.DB == nil || opts.Config == nil || opts.BlobStore == nil || opts.Sandboxes == nil {
		return nil, fmt.Errorf("%w: db, config, blobstore, and sandboxes are required", ErrInvalidRequest)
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
		return nil, fmt.Errorf("clone sealer: %w", err)
	}
	zstdLevel := opts.ZstdLevel
	if zstdLevel <= 0 {
		zstdLevel = opts.Config.Checkpoint.ZstdLevel
	}
	maxChunkSize := opts.Config.Chunk.Max
	if maxChunkSize <= 0 {
		maxChunkSize = 4 * 1024 * 1024
	}
	comp, err := chunker.NewCompressor(zstdLevel, maxChunkSize)
	if err != nil {
		return nil, fmt.Errorf("clone compressor: %w", err)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	capChecker := opts.Capacity
	if capChecker == nil {
		capChecker = &defaultCapacityChecker{cfg: opts.Config, sandboxes: opts.Sandboxes}
	}
	return &Service{
		db:              opts.DB,
		cfg:             opts.Config,
		blobs:           opts.BlobStore,
		keys:            opts.Keys,
		keyProviderFunc: opts.KeyProviderFunc,
		sandboxes:       opts.Sandboxes,
		ownerLocker:     opts.OwnerLocker,
		capacity:        capChecker,
		bus:             opts.Bus,
		runner:          opts.Runner,
		sealer:          sealer,
		compressor:      comp,
		logger:          logger,
		now:             nowFn,
		faultHook:       opts.FaultHook,
	}, nil
}

// RegisterJobHandlers binds JobKindClone on runner for asynchronous job execution.
func (s *Service) RegisterJobHandlers(runner *jobs.Runner) {
	if runner == nil {
		return
	}
	s.runner = runner
	runner.Register(JobKindClone, s.runJob)
}

// Submit validates and queues an asynchronous sandbox clone job (idempotent via Idempotency-Key).
func (s *Service) Submit(ctx context.Context, sourceSandboxID string, req Request, idempotencyKey string) (jobs.Job, error) {
	if s.runner == nil {
		return jobs.Job{}, fmt.Errorf("%w: job runner not configured", ErrInvalidRequest)
	}
	if err := sandbox.ValidateID(sourceSandboxID); err != nil {
		return jobs.Job{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	reqNorm, err := s.normalizeAndValidateRequest(ctx, sourceSandboxID, req)
	if err != nil {
		return jobs.Job{}, err
	}

	payload := clonePayload{
		SourceSandboxID: sourceSandboxID,
		Request:         reqNorm,
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return jobs.Job{}, err
	}

	reqSum := sha256.Sum256(payloadBytes)
	reqHash := hex.EncodeToString(reqSum[:])
	keyHash := ""
	if trimmedKey := strings.TrimSpace(idempotencyKey); trimmedKey != "" {
		kSum := sha256.Sum256([]byte(trimmedKey))
		keyHash = hex.EncodeToString(kSum[:])

		var existingJobID, existingReqHash string
		err := s.db.DB().QueryRowContext(
			ctx,
			`SELECT job_id, req_hash FROM clone_idempotency WHERE source_sandbox_id = ? AND key_hash = ?`,
			sourceSandboxID, keyHash,
		).Scan(&existingJobID, &existingReqHash)
		if err == nil {
			if existingReqHash != reqHash {
				return jobs.Job{}, fmt.Errorf("%w: idempotency key already used with different clone parameters", ErrConflict)
			}
			existingJob, jErr := s.runner.Get(ctx, existingJobID)
			if jErr == nil {
				return existingJob, nil
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return jobs.Job{}, err
		}
	}

	src, err := s.sandboxes.Get(ctx, sourceSandboxID)
	if err != nil {
		return jobs.Job{}, mapSandboxLookupErr(err)
	}

	job, err := s.runner.Submit(ctx, jobs.SubmitRequest{
		Kind:      JobKindClone,
		OwnerID:   src.OwnerID,
		SandboxID: sourceSandboxID,
		Payload:   json.RawMessage(payloadBytes),
	})
	if err != nil {
		return jobs.Job{}, err
	}

	if keyHash != "" {
		_, _ = s.db.DB().ExecContext(
			ctx,
			`INSERT INTO clone_idempotency (source_sandbox_id, key_hash, job_id, req_hash, created_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(source_sandbox_id, key_hash) DO NOTHING`,
			sourceSandboxID, keyHash, job.ID, reqHash, s.now().UnixNano(),
		)
	}
	return job, nil
}

// CloneSync executes a clone synchronously and returns the cloned cold sandbox.
func (s *Service) CloneSync(ctx context.Context, sourceSandboxID string, req Request) (Result, error) {
	if err := sandbox.ValidateID(sourceSandboxID); err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	reqNorm, err := s.normalizeAndValidateRequest(ctx, sourceSandboxID, req)
	if err != nil {
		return Result{}, err
	}
	src, err := s.sandboxes.Get(ctx, sourceSandboxID)
	if err != nil {
		return Result{}, mapSandboxLookupErr(err)
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	jobID := "clone_" + hex.EncodeToString(rnd[:])
	rep := &syncReporter{
		job: jobs.Job{
			ID:        jobID,
			Kind:      JobKindClone,
			OwnerID:   src.OwnerID,
			SandboxID: sourceSandboxID,
			Status:    jobs.StatusRunning,
		},
	}
	return s.executeClone(ctx, clonePayload{SourceSandboxID: sourceSandboxID, Request: reqNorm}, rep)
}

// Reconcile cleans up incomplete clone runs, leftover in-flight chunk pins, temporary checkpoint
// references, and pre-allocated host resources after an unclean daemon restart or SIGKILL.
func (s *Service) Reconcile(ctx context.Context) error {
	rows, err := s.db.DB().QueryContext(
		ctx,
		`SELECT job_id, target_sandbox_id FROM clone_runs WHERE phase IN (?, ?, ?)`,
		phaseValidating, phaseAllocated, phaseSealing,
	)
	if err != nil {
		return fmt.Errorf("clone reconcile query: %w", err)
	}
	type staleRun struct {
		jobID    string
		targetID string
	}
	var stale []staleRun
	for rows.Next() {
		var r staleRun
		if sErr := rows.Scan(&r.jobID, &r.targetID); sErr != nil {
			_ = rows.Close()
			return sErr
		}
		stale = append(stale, r)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

	nowNS := s.now().UnixNano()
	for _, r := range stale {
		if r.targetID != "" {
			s.sandboxes.ReleaseCloneTargetByID(ctx, r.targetID)
		}
		_ = s.db.Tx(ctx, func(tx *sql.Tx) error {
			if r.targetID != "" {
				// Defensive delete: uncommitted clone rows must not linger.
				_, _ = tx.ExecContext(ctx, `DELETE FROM sandboxes WHERE id = ?`, r.targetID)
			}
			_, _ = tx.ExecContext(ctx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, r.jobID)
			_, _ = tx.ExecContext(ctx, `DELETE FROM checkpoint_references WHERE ref_kind = ? AND ref_id = ?`, refKindClone, r.jobID)
			_, _ = tx.ExecContext(ctx, `UPDATE clone_runs SET phase = ?, error_msg = 'cleaned up after unclean shutdown', updated_at = ? WHERE job_id = ?`, phaseFailed, nowNS, r.jobID)
			return nil
		})
	}
	return nil
}

func (s *Service) runJob(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
	var p clonePayload
	if err := json.Unmarshal(rep.Job().Payload, &p); err != nil {
		return nil, fmt.Errorf("%w: decode clone payload: %w", ErrInvalidRequest, err)
	}
	res, err := s.executeClone(ctx, p, rep)
	if err != nil {
		return nil, err
	}
	return json.Marshal(res)
}

func (s *Service) normalizeAndValidateRequest(ctx context.Context, sourceSandboxID string, req Request) (Request, error) {
	req.OwnerID = strings.TrimSpace(req.OwnerID)
	req.Name = strings.TrimSpace(req.Name)
	req.CheckpointID = strings.TrimSpace(req.CheckpointID)
	req.Username = strings.TrimSpace(req.Username)

	if err := sandbox.ValidateName(req.Name); err != nil {
		return Request{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	includeSys := true
	if req.IncludeSystem != nil {
		includeSys = *req.IncludeSystem
	}
	includeHome := true
	if req.IncludeHome != nil {
		includeHome = *req.IncludeHome
	}
	if !includeSys && !includeHome {
		return Request{}, fmt.Errorf("%w: at least one of include_system or include_home must be true", ErrInvalidRequest)
	}
	req.IncludeSystem = &includeSys
	req.IncludeHome = &includeHome

	if req.CheckpointID != "" && !strings.HasPrefix(req.CheckpointID, "ckpt_") {
		return Request{}, fmt.Errorf("%w: invalid checkpoint_id %q", ErrInvalidRequest, req.CheckpointID)
	}

	src, err := s.sandboxes.Get(ctx, sourceSandboxID)
	if err != nil {
		return Request{}, mapSandboxLookupErr(err)
	}
	if req.OwnerID != "" && req.OwnerID != src.OwnerID {
		return Request{}, fmt.Errorf("%w: source owner %q != requested owner %q", ErrCrossOwnerClone, src.OwnerID, req.OwnerID)
	}
	if req.Username != "" && req.Username != src.Username {
		return Request{}, fmt.Errorf("%w: clone username is immutable and must match source username %q", ErrInvalidRequest, src.Username)
	}
	if src.Name == req.Name {
		return Request{}, fmt.Errorf("%w: owner %q already has sandbox named %q", ErrConflict, src.OwnerID, req.Name)
	}

	var dup int
	if err := s.db.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM sandboxes WHERE owner_id = ? AND name = ? AND deleted_at IS NULL`,
		src.OwnerID, req.Name,
	).Scan(&dup); err != nil {
		return Request{}, err
	}
	if dup > 0 {
		return Request{}, fmt.Errorf("%w: owner %q already has active sandbox %q", ErrConflict, src.OwnerID, req.Name)
	}

	lim, err := s.sandboxes.ValidateLimitsForCreate(req.Limits)
	if err != nil {
		return Request{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	req.Limits = &lim

	if req.Hooks != nil {
		if err := s.sandboxes.ValidateHooksWithPolicy(*req.Hooks); err != nil {
			return Request{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
	}

	if err := s.capacity.CheckAdmission(ctx, lim); err != nil {
		return Request{}, err
	}

	return req, nil
}

func (s *Service) executeClone(ctx context.Context, p clonePayload, rep jobs.Reporter) (res Result, retErr error) {
	jobID := rep.Job().ID
	src, err := s.sandboxes.Get(ctx, p.SourceSandboxID)
	if err != nil {
		return Result{}, mapSandboxLookupErr(err)
	}
	if p.Request.OwnerID != "" && p.Request.OwnerID != src.OwnerID {
		return Result{}, fmt.Errorf("%w: source owner %q != requested owner %q", ErrCrossOwnerClone, src.OwnerID, p.Request.OwnerID)
	}

	includeSys := p.Request.IncludeSystem == nil || *p.Request.IncludeSystem
	includeHome := p.Request.IncludeHome == nil || *p.Request.IncludeHome

	lim := src.Limits
	if p.Request.Limits != nil {
		lim = *p.Request.Limits
	}
	if err := s.capacity.CheckAdmission(ctx, lim); err != nil {
		return Result{}, err
	}

	if s.ownerLocker != nil {
		unlockOwner := s.ownerLocker.RLockOwner(src.OwnerID)
		defer unlockOwner()
	}

	// Track run in DB and pin source checkpoints BEFORE validating/sealing so neither retention nor
	// GC can delete source checkpoints or data chunks concurrently while re-sealing executes.
	nowNS := s.now().UnixNano()
	if _, err := s.db.DB().ExecContext(
		ctx,
		`INSERT INTO clone_runs (job_id, owner_id, source_sandbox_id, target_name, phase, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(job_id) DO UPDATE SET phase = excluded.phase, updated_at = excluded.updated_at`,
		jobID, src.OwnerID, src.ID, p.Request.Name, phaseValidating, nowNS, nowNS,
	); err != nil {
		return Result{}, fmt.Errorf("clone create run record: %w", err)
	}

	var alloc *sandbox.CloneAllocations
	var targetID string
	committed := false
	defer func() {
		cleanupCtx := context.WithoutCancel(ctx)
		if !committed {
			if alloc != nil {
				s.sandboxes.ReleaseCloneHostResources(cleanupCtx, alloc)
			} else if targetID != "" {
				s.sandboxes.ReleaseCloneTargetByID(cleanupCtx, targetID)
			}
			_ = s.db.Tx(cleanupCtx, func(tx *sql.Tx) error {
				if targetID != "" {
					_, _ = tx.ExecContext(cleanupCtx, `DELETE FROM sandboxes WHERE id = ?`, targetID)
				}
				_, _ = tx.ExecContext(cleanupCtx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, jobID)
				_, _ = tx.ExecContext(cleanupCtx, `DELETE FROM checkpoint_references WHERE ref_kind = ? AND ref_id = ?`, refKindClone, jobID)
				errTxt := ""
				if retErr != nil {
					errTxt = retErr.Error()
				}
				_, _ = tx.ExecContext(cleanupCtx, `UPDATE clone_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE job_id = ?`, phaseFailed, errTxt, s.now().UnixNano(), jobID)
				return nil
			})
			if retErr != nil {
				s.emitEvent(cleanupCtx, events.EventCloneFailed, src.OwnerID, src.ID, jobID, map[string]any{
					"source_sandbox_id": src.ID,
					"target_name":       p.Request.Name,
					"error":             retErr.Error(),
				})
			}
		}
	}()

	var (
		sysSrc  sourceCheckpoint
		homeSrc sourceCheckpoint
		hasSys  bool
		hasHome bool
	)
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		var rErr error
		sysSrc, homeSrc, hasSys, hasHome, rErr = s.resolveSourceCheckpointsTx(ctx, tx, src.ID, src.OwnerID, p.Request.CheckpointID, includeSys, includeHome)
		if rErr != nil {
			return rErr
		}
		pinNow := s.now().UnixNano()
		if hasSys {
			if _, e := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO checkpoint_references (checkpoint_id, ref_kind, ref_id, created_at) VALUES (?, ?, ?, ?)`,
				sysSrc.ID, refKindClone, jobID, pinNow,
			); e != nil {
				return e
			}
		}
		if hasHome {
			if _, e := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO checkpoint_references (checkpoint_id, ref_kind, ref_id, created_at) VALUES (?, ?, ?, ?)`,
				homeSrc.ID, refKindClone, jobID, pinNow,
			); e != nil {
				return e
			}
		}
		_, e := tx.ExecContext(ctx,
			`UPDATE clone_runs SET source_sys_ckpt_id = ?, source_home_ckpt_id = ?, updated_at = ? WHERE job_id = ?`,
			sysSrc.ID, homeSrc.ID, pinNow, jobID,
		)
		return e
	})
	if err != nil {
		return Result{}, err
	}

	if err := s.fault("clone.after_ref", jobID); err != nil {
		return Result{}, err
	}

	s.emitEvent(ctx, events.EventCloneStarted, src.OwnerID, src.ID, jobID, map[string]any{
		"source_sandbox_id": src.ID,
		"target_name":       p.Request.Name,
		"include_system":    hasSys,
		"include_home":      hasHome,
	})
	_ = rep.Progress(ctx, 10, "validating source checkpoints and store availability")

	kp, err := s.resolveKeyProvider()
	if err != nil {
		return Result{}, err
	}
	idKey, err := kp.GetOwnerKey(ctx, src.OwnerID, keys.PurposeID, 0)
	if err != nil {
		return Result{}, fmt.Errorf("derive id key: %w", err)
	}
	defer idKey.Zeroize()
	manKey, err := kp.GetOwnerKey(ctx, src.OwnerID, keys.PurposeManifest, 0)
	if err != nil {
		return Result{}, fmt.Errorf("derive manifest key: %w", err)
	}
	defer manKey.Zeroize()

	// Validate source roots, check EVERY manifest + data chunk exists in BlobStore, and pin chunk IDs
	// in inflight_run_chunks BEFORE allocating target sandbox resources.
	type loadedSource struct {
		ckpt       sourceCheckpoint
		root       manifest.Root
		rootSHA256 string
		srcManKey  keys.DerivedKey
		chunkSizes map[string]int64
	}
	var loaded []loadedSource
	defer func() {
		for i := range loaded {
			loaded[i].srcManKey.Zeroize()
		}
	}()
	for _, sc := range []struct {
		ok bool
		cp sourceCheckpoint
	}{
		{hasSys, sysSrc},
		{hasHome, homeSrc},
	} {
		if !sc.ok {
			continue
		}
		if sc.cp.OwnerID != src.OwnerID {
			return Result{}, fmt.Errorf("%w: checkpoint owner %q != sandbox owner %q", ErrCrossOwnerClone, sc.cp.OwnerID, src.OwnerID)
		}
		sealedRoot, rErr := readBlobBounded(ctx, s.blobs, src.OwnerID, sc.cp.ManifestBlobID, manifest.MaxRootBlobPlaintext+4096)
		if rErr != nil {
			if errors.Is(rErr, blobstore.ErrNotFound) {
				return Result{}, fmt.Errorf("%w: manifest root %s missing", ErrCheckpointMissing, sc.cp.ManifestBlobID)
			}
			return Result{}, fmt.Errorf("%w: fetch manifest root %s: %w", ErrCheckpointMissing, sc.cp.ManifestBlobID, rErr)
		}
		rootKeyID, kErr := crypto.ExtractKeyID(sealedRoot)
		if kErr != nil {
			return Result{}, fmt.Errorf("%w: inspect source manifest %s: %w", ErrCheckpointMissing, sc.cp.ID, kErr)
		}
		srcManKey, kErr := keys.ResolveKeyByID(ctx, kp, src.OwnerID, keys.PurposeManifest, rootKeyID)
		if kErr != nil {
			return Result{}, fmt.Errorf("%w: resolve manifest key for %s: %w", ErrCheckpointMissing, sc.cp.ID, kErr)
		}
		root, actualSHA, oErr := manifest.OpenRoot(s.sealer, srcManKey, src.OwnerID, src.ID, sc.cp.Scope, sc.cp.ManifestBlobID, sc.cp.ManifestSHA256, sealedRoot)
		if oErr != nil {
			srcManKey.Zeroize()
			return Result{}, fmt.Errorf("%w: verify source manifest %s: %w", ErrCheckpointMissing, sc.cp.ID, oErr)
		}
		if root.Seq != sc.cp.Seq || root.ParentManifestHash != sc.cp.ParentManifestHash {
			srcManKey.Zeroize()
			return Result{}, fmt.Errorf("%w: source manifest chain mismatch on %s", ErrCheckpointMissing, sc.cp.ID)
		}

		// Load recorded chunk sizes from DB chunk_refs and verify all manifest + data chunks exist in BlobStore.
		sizes, dErr := s.loadCheckpointChunkSizes(ctx, src.OwnerID, sc.cp.ID)
		if dErr != nil {
			srcManKey.Zeroize()
			return Result{}, dErr
		}
		toCheck := make([]string, 0, len(sizes)+len(root.Chunks)+1)
		seenCheck := make(map[string]struct{}, len(sizes)+len(root.Chunks)+1)
		for cid := range sizes {
			seenCheck[cid] = struct{}{}
			toCheck = append(toCheck, cid)
		}
		for _, mc := range root.Chunks {
			if _, ok := seenCheck[mc.ChunkID]; !ok {
				seenCheck[mc.ChunkID] = struct{}{}
				toCheck = append(toCheck, mc.ChunkID)
			}
		}
		if err := s.verifyChunksExistInStore(ctx, src.OwnerID, toCheck); err != nil {
			srcManKey.Zeroize()
			return Result{}, err
		}
		if err := s.pinInflightChunks(ctx, jobID, src.OwnerID, sizes); err != nil {
			srcManKey.Zeroize()
			return Result{}, err
		}

		loaded = append(loaded, loadedSource{
			ckpt:       sc.cp,
			root:       root,
			rootSHA256: actualSHA,
			srcManKey:  srcManKey,
			chunkSizes: sizes,
		})
	}

	targetID, err = s.sandboxes.AllocateCloneTargetID()
	if err != nil {
		return Result{}, err
	}
	if _, err := s.db.DB().ExecContext(
		ctx,
		`UPDATE clone_runs SET target_sandbox_id = ?, phase = ?, updated_at = ? WHERE job_id = ?`,
		targetID, phaseAllocated, s.now().UnixNano(), jobID,
	); err != nil {
		return Result{}, err
	}
	alloc, err = s.sandboxes.AllocateCloneHostResources(ctx, targetID)
	if err != nil {
		return Result{}, err
	}
	if err := s.fault("clone.after_alloc", jobID); err != nil {
		return Result{}, err
	}

	if _, err := s.db.DB().ExecContext(
		ctx,
		`UPDATE clone_runs SET phase = ?, updated_at = ? WHERE job_id = ?`,
		phaseSealing, s.now().UnixNano(), jobID,
	); err != nil {
		return Result{}, err
	}
	_ = rep.Progress(ctx, 35, "re-sealing checkpoint manifests")

	var (
		prepared      []preparedScopeClone
		totalReused   int
		totalNewBytes int64
	)
	for i, ls := range loaded {
		pScope, pErr := s.resealScope(ctx, jobID, src.OwnerID, targetID, ls.ckpt, ls.root, ls.rootSHA256, ls.chunkSizes, ls.srcManKey, idKey, manKey)
		if pErr != nil {
			return Result{}, pErr
		}
		prepared = append(prepared, pScope)
		totalReused += pScope.dataChunkCount
		totalNewBytes += pScope.manifestBytes

		pct := 60
		step := "clone.after_reseal_sys"
		if i > 0 {
			pct = 85
			step = "clone.after_reseal_home"
		}
		_ = rep.Progress(ctx, pct, "sealed "+string(ls.ckpt.Scope)+" manifest")
		s.emitEvent(ctx, events.EventCloneProgress, src.OwnerID, targetID, jobID, map[string]any{
			"scope":        string(ls.ckpt.Scope),
			"progress_pct": pct,
		})
		if err := s.fault(step, jobID); err != nil {
			return Result{}, err
		}
	}

	// Build cloned sandbox spec: hooks are NOT inherited from source unless explicitly passed in req.
	var cloneHooks sandbox.Hooks
	if p.Request.Hooks != nil {
		cloneHooks = *p.Request.Hooks
	}
	lastCkptID := ""
	if len(prepared) > 0 {
		lastCkptID = prepared[len(prepared)-1].newCkptID
	}
	newSB := &sandbox.Sandbox{
		ID:               targetID,
		OwnerID:          src.OwnerID,
		Name:             p.Request.Name,
		Username:         src.Username,
		UID:              src.UID,
		Image:            src.Image,
		Toolchains:       append([]string(nil), src.Toolchains...),
		Limits:           lim,
		IdlePolicy:       src.IdlePolicy,
		CheckpointPolicy: src.CheckpointPolicy,
		Env:              cloneEnvMap(src.Env),
		Hooks:            cloneHooks,
		State:            sandbox.StateCold,
		KeepAlive:        src.KeepAlive,
		LastCheckpointID: lastCkptID,
	}

	var sysNewID, homeNewID string
	for _, pr := range prepared {
		switch pr.src.Scope {
		case manifest.ScopeSystem:
			sysNewID = pr.newCkptID
		case manifest.ScopeHome:
			homeNewID = pr.newCkptID
		}
	}

	// Single atomic SQLite commit: inserts sandbox row (StateCold), new checkpoints, chunk_refs,
	// chunks upsert, owner GC generation bump, clears inflight_run_chunks & temp refs, and updates clone_runs.
	if err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		commitNs := s.now().UnixNano()
		if err := s.sandboxes.InsertColdCloneTx(ctx, tx, newSB, alloc); err != nil {
			return err
		}
		for _, pr := range prepared {
			metaRaw, _ := json.Marshal(map[string]any{
				"cloned_from": pr.root.ClonedFrom,
			})
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO checkpoints (
					id, sandbox_id, owner_id, seq, scope, kind, label, pinned, expires_at,
					manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
					base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json,
					created_at, completed_at
				) VALUES (?, ?, ?, 1, ?, 'manual', '', 0, NULL, ?, ?, '', ?, ?, ?, ?, ?, 'completed', ?, ?, ?)`,
				pr.newCkptID, newSB.ID, newSB.OwnerID, string(pr.src.Scope),
				pr.rootBlobID, pr.rootSHA256, pr.root.TreeSummaryHash,
				pr.root.BaseImageDigest, int64(pr.root.EntryCount), int64(pr.root.TotalDataBytes), //nolint:gosec // bounded counts
				totalStoredBytes(pr.referenced), string(metaRaw), commitNs, commitNs,
			); err != nil {
				return fmt.Errorf("clone insert checkpoint %s: %w", pr.newCkptID, err)
			}

			refStmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO chunk_refs (owner_id, chunk_id, checkpoint_id, size_bytes, created_at) VALUES (?, ?, ?, ?, ?)`)
			if err != nil {
				return err
			}
			chunkStmt, err := tx.PrepareContext(ctx, `
				INSERT INTO chunks (owner_id, chunk_id, size_bytes, first_seen_at, last_seen_at, first_unreferenced_at)
				VALUES (?, ?, ?, ?, ?, NULL)
				ON CONFLICT(owner_id, chunk_id) DO UPDATE SET
					size_bytes = CASE WHEN excluded.size_bytes > 0 THEN excluded.size_bytes ELSE chunks.size_bytes END,
					last_seen_at = excluded.last_seen_at,
					first_unreferenced_at = NULL`)
			if err != nil {
				_ = refStmt.Close()
				return err
			}
			for cid, sz := range pr.referenced {
				if _, e := refStmt.ExecContext(ctx, newSB.OwnerID, cid, pr.newCkptID, sz, commitNs); e != nil {
					_ = refStmt.Close()
					_ = chunkStmt.Close()
					return e
				}
				if _, e := chunkStmt.ExecContext(ctx, newSB.OwnerID, cid, sz, commitNs, commitNs); e != nil {
					_ = refStmt.Close()
					_ = chunkStmt.Close()
					return e
				}
			}
			_ = refStmt.Close()
			_ = chunkStmt.Close()
		}

		if _, err := tx.ExecContext(ctx, `
			INSERT INTO owner_gc_state (owner_id, generation, updated_at)
			VALUES (?, 1, ?)
			ON CONFLICT(owner_id) DO UPDATE SET generation = generation + 1, updated_at = excluded.updated_at`,
			newSB.OwnerID, commitNs,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, jobID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM checkpoint_references WHERE ref_kind = ? AND ref_id = ?`, refKindClone, jobID); err != nil {
			return err
		}
		auditDetails, _ := json.Marshal(map[string]any{
			"source_sandbox_id":  src.ID,
			"system_checkpoint":  sysNewID,
			"home_checkpoint":    homeNewID,
			"data_chunks_reused": totalReused,
		})
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
			VALUES ('stratad', ?, ?, 'sandbox.clone', ?, 'allowed', ?, ?)`,
			newSB.OwnerID, newSB.ID, "sandbox/"+newSB.ID, string(auditDetails), commitNs,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE clone_runs SET phase = ?, updated_at = ? WHERE job_id = ?`,
			phaseCommitted, commitNs, jobID,
		); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return Result{}, err
	}

	committed = true
	if lErr := s.sandboxes.FinalizeColdCloneLayout(newSB); lErr != nil {
		s.logger.Warn("cold clone disk layout sync warning", slog.String("sandbox_id", newSB.ID), slog.String("error", lErr.Error()))
	}
	if err := s.fault("clone.after_commit", jobID); err != nil {
		return Result{}, err
	}

	_ = rep.Progress(ctx, 100, "cloned")
	s.emitEvent(ctx, events.EventCloneCompleted, newSB.OwnerID, newSB.ID, jobID, map[string]any{
		"source_sandbox_id":    src.ID,
		"clone_sandbox_id":     newSB.ID,
		"system_checkpoint_id": sysNewID,
		"home_checkpoint_id":   homeNewID,
		"data_chunks_reused":   totalReused,
		"manifest_bytes_new":   totalNewBytes,
	})
	s.emitEvent(ctx, events.EventSandboxStateChanged, newSB.OwnerID, newSB.ID, "", map[string]any{
		"state": sandbox.StateCold,
	})

	return Result{
		Sandbox:            newSB,
		SourceSandboxID:    src.ID,
		SystemCheckpointID: sysNewID,
		HomeCheckpointID:   homeNewID,
		DataChunksReused:   totalReused,
		ManifestBytesNew:   totalNewBytes,
	}, nil
}

func (s *Service) resealScope(
	ctx context.Context,
	jobID, ownerID, targetSandboxID string,
	srcCkpt sourceCheckpoint,
	srcRoot manifest.Root,
	srcRootSHA256 string,
	srcChunkSizes map[string]int64,
	srcManKey, idKey, manKey keys.DerivedKey,
) (preparedScopeClone, error) {
	newCkptID := newCheckpointID()
	referenced := make(map[string]int64)
	dataSet := make(map[string]struct{})
	var manifestBytes int64

	w, err := manifest.NewWriter(manifest.WriterConfig{
		SandboxID:          targetSandboxID,
		OwnerID:            ownerID,
		Kind:               srcRoot.Kind,
		Seq:                1,
		ParentManifestHash: "",
		ClonedFrom: &manifest.CloneProvenance{
			SourceSandboxID:      srcCkpt.SandboxID,
			SourceCheckpointID:   srcCkpt.ID,
			SourceSeq:            srcRoot.Seq,
			SourceManifestSHA256: srcRootSHA256,
		},
		CreatedAt:       s.now().UTC(),
		BaseImageDigest: srcRoot.BaseImageDigest,
		Layers:          srcRoot.Layers,
		Sealer:          s.sealer,
		Compressor:      s.compressor,
		ManifestKey:     manKey,
		IDKey:           idKey,
		EmitChunk: func(ctx context.Context, chunkID string, sealedBlob []byte, _ chunker.CompressionCodec, _ int) error {
			sz := int64(len(sealedBlob))
			if err := s.pinInflightChunks(ctx, jobID, ownerID, map[string]int64{chunkID: sz}); err != nil {
				return err
			}
			if pErr := s.blobs.Put(ctx, ownerID, chunkID, bytes.NewReader(sealedBlob), sz); pErr != nil {
				return fmt.Errorf("upload cloned manifest chunk %s: %w", chunkID, pErr)
			}
			referenced[chunkID] = sz
			manifestBytes += sz
			return nil
		},
	})
	if err != nil {
		return preparedScopeClone{}, err
	}

	var nsSize uint32
	if s.cfg != nil {
		nsSize = s.cfg.Userns.Pool.Size
	}
	nsSize = manifest.NormalizeUsernsSize(nsSize)

	err = manifest.ReadEntriesInNamespace(
		ctx,
		srcRoot,
		s.sealer,
		srcManKey,
		nsSize,
		func(ctx context.Context, chunkID string) ([]byte, error) {
			return readBlobBounded(ctx, s.blobs, ownerID, chunkID, manifest.MaxManifestChunkPlaintext+4096)
		},
		func(e manifest.Entry) error {
			if err := manifest.ValidateNamespaceIDs(e.UID, e.GID, nsSize); err != nil {
				return err
			}
			for _, ex := range e.Extents {
				if ex.Kind != manifest.ExtentData {
					continue
				}
				for _, cr := range ex.Chunks {
					sz, ok := srcChunkSizes[cr.ChunkID]
					if !ok {
						return fmt.Errorf("%w: chunk %s missing from chunk_refs", ErrCheckpointMissing, cr.ChunkID)
					}
					dataSet[cr.ChunkID] = struct{}{}
					referenced[cr.ChunkID] = sz
				}
			}
			return w.WriteEntry(ctx, e)
		},
	)
	if err != nil {
		return preparedScopeClone{}, fmt.Errorf("%w: read source manifest %s: %w", ErrCheckpointMissing, srcCkpt.ID, err)
	}

	newRoot, sealedRoot, rootBlobID, rootSHA, err := w.Finalize(ctx)
	if err != nil {
		return preparedScopeClone{}, err
	}
	rootSz := int64(len(sealedRoot))
	if err := s.pinInflightChunks(ctx, jobID, ownerID, map[string]int64{rootBlobID: rootSz}); err != nil {
		return preparedScopeClone{}, err
	}
	if err := s.blobs.Put(ctx, ownerID, rootBlobID, bytes.NewReader(sealedRoot), rootSz); err != nil {
		return preparedScopeClone{}, fmt.Errorf("upload cloned manifest root %s: %w", rootBlobID, err)
	}
	referenced[rootBlobID] = rootSz
	manifestBytes += rootSz

	return preparedScopeClone{
		src:            srcCkpt,
		newCkptID:      newCkptID,
		root:           newRoot,
		sealedRoot:     sealedRoot,
		rootBlobID:     rootBlobID,
		rootSHA256:     rootSHA,
		referenced:     referenced,
		dataChunkCount: len(dataSet),
		manifestBytes:  manifestBytes,
	}, nil
}

func (s *Service) resolveSourceCheckpointsTx(
	ctx context.Context,
	tx *sql.Tx,
	sandboxID, ownerID, specificCkptID string,
	includeSys, includeHome bool,
) (sysCp, homeCp sourceCheckpoint, hasSys, hasHome bool, err error) {
	if specificCkptID != "" {
		spec, gErr := queryCheckpointTx(ctx, tx, `SELECT id, sandbox_id, owner_id, seq, scope, kind, manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash, base_image_digest, entry_count, bytes_raw FROM checkpoints WHERE id = ? AND status = 'completed'`, specificCkptID)
		if gErr != nil {
			if errors.Is(gErr, sql.ErrNoRows) {
				return sourceCheckpoint{}, sourceCheckpoint{}, false, false, fmt.Errorf("%w: checkpoint %s not found or incomplete", ErrNotFound, specificCkptID)
			}
			return sourceCheckpoint{}, sourceCheckpoint{}, false, false, gErr
		}
		if spec.OwnerID != ownerID {
			return sourceCheckpoint{}, sourceCheckpoint{}, false, false, fmt.Errorf("%w: checkpoint owner %q != sandbox owner %q", ErrCrossOwnerClone, spec.OwnerID, ownerID)
		}
		if spec.SandboxID != sandboxID {
			return sourceCheckpoint{}, sourceCheckpoint{}, false, false, fmt.Errorf("%w: checkpoint %s does not belong to sandbox %s", ErrNotFound, specificCkptID, sandboxID)
		}
		switch spec.Scope {
		case manifest.ScopeSystem:
			if includeSys {
				sysCp = spec
				hasSys = true
			}
			if includeHome {
				pairID, pErr := findPairedScopeCheckpointTx(ctx, tx, spec.ID, sandboxID, manifest.ScopeHome)
				if pErr == nil && pairID != "" {
					homeCp, err = queryCheckpointTx(ctx, tx, `SELECT id, sandbox_id, owner_id, seq, scope, kind, manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash, base_image_digest, entry_count, bytes_raw FROM checkpoints WHERE id = ? AND status = 'completed'`, pairID)
					if err == nil {
						hasHome = true
					}
				}
				if !hasHome {
					homeCp, err = queryLatestScopeTx(ctx, tx, sandboxID, manifest.ScopeHome)
					if err != nil {
						if errors.Is(err, sql.ErrNoRows) {
							return sourceCheckpoint{}, sourceCheckpoint{}, false, false, fmt.Errorf("%w: source sandbox has no home checkpoint (pass include_home=false / --no-home)", ErrNotFound)
						}
						return sourceCheckpoint{}, sourceCheckpoint{}, false, false, err
					}
					hasHome = true
				}
			}
		case manifest.ScopeHome:
			if includeHome {
				homeCp = spec
				hasHome = true
			}
			if includeSys {
				pairID, pErr := findPairedScopeCheckpointTx(ctx, tx, spec.ID, sandboxID, manifest.ScopeSystem)
				if pErr == nil && pairID != "" {
					sysCp, err = queryCheckpointTx(ctx, tx, `SELECT id, sandbox_id, owner_id, seq, scope, kind, manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash, base_image_digest, entry_count, bytes_raw FROM checkpoints WHERE id = ? AND status = 'completed'`, pairID)
					if err == nil {
						hasSys = true
					}
				}
				if !hasSys {
					sysCp, err = queryLatestScopeTx(ctx, tx, sandboxID, manifest.ScopeSystem)
					if err != nil {
						if errors.Is(err, sql.ErrNoRows) {
							return sourceCheckpoint{}, sourceCheckpoint{}, false, false, fmt.Errorf("%w: source sandbox has no system checkpoint (pass include_system=false)", ErrNotFound)
						}
						return sourceCheckpoint{}, sourceCheckpoint{}, false, false, err
					}
					hasSys = true
				}
			}
		}
		if !hasSys && !hasHome {
			return sourceCheckpoint{}, sourceCheckpoint{}, false, false, fmt.Errorf("%w: checkpoint %s scope %s excluded by clone options", ErrInvalidRequest, specificCkptID, spec.Scope)
		}
		return sysCp, homeCp, hasSys, hasHome, nil
	}

	if includeSys {
		sysCp, err = queryLatestScopeTx(ctx, tx, sandboxID, manifest.ScopeSystem)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return sourceCheckpoint{}, sourceCheckpoint{}, false, false, fmt.Errorf("%w: source sandbox %s has no completed system checkpoint", ErrNotFound, sandboxID)
			}
			return sourceCheckpoint{}, sourceCheckpoint{}, false, false, err
		}
		hasSys = true
	}
	if includeHome {
		homeCp, err = queryLatestScopeTx(ctx, tx, sandboxID, manifest.ScopeHome)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return sourceCheckpoint{}, sourceCheckpoint{}, false, false, fmt.Errorf("%w: source sandbox %s has no completed home checkpoint", ErrNotFound, sandboxID)
			}
			return sourceCheckpoint{}, sourceCheckpoint{}, false, false, err
		}
		hasHome = true
	}
	return sysCp, homeCp, hasSys, hasHome, nil
}

func queryLatestScopeTx(ctx context.Context, tx *sql.Tx, sandboxID string, scope manifest.ScopeKind) (sourceCheckpoint, error) {
	return queryCheckpointTx(ctx, tx, `
		SELECT id, sandbox_id, owner_id, seq, scope, kind, manifest_blob_id, manifest_sha256,
		       parent_manifest_hash, tree_summary_hash, base_image_digest, entry_count, bytes_raw
		FROM checkpoints
		WHERE sandbox_id = ? AND scope = ? AND status = 'completed'
		ORDER BY seq DESC
		LIMIT 1`, sandboxID, string(scope))
}

func queryCheckpointTx(ctx context.Context, tx *sql.Tx, query string, args ...any) (sourceCheckpoint, error) {
	var (
		cp      sourceCheckpoint
		seq     int64
		scope   string
		entries int64
	)
	err := tx.QueryRowContext(ctx, query, args...).Scan(
		&cp.ID, &cp.SandboxID, &cp.OwnerID, &seq, &scope, &cp.Kind,
		&cp.ManifestBlobID, &cp.ManifestSHA256, &cp.ParentManifestHash,
		&cp.TreeSummaryHash, &cp.BaseImageDigest, &entries, &cp.BytesRaw,
	)
	if err != nil {
		return sourceCheckpoint{}, err
	}
	cp.Seq = uint64(max(seq, 0)) // #nosec G115 -- seq >= 1
	cp.Scope = manifest.ScopeKind(scope)
	cp.EntryCount = uint64(max(entries, 0)) // #nosec G115 -- entry_count >= 0
	return cp, nil
}

func findPairedScopeCheckpointTx(ctx context.Context, tx *sql.Tx, ckptID, sandboxID string, wantScope manifest.ScopeKind) (string, error) {
	var pairedID string
	err := tx.QueryRowContext(ctx, `
		SELECT r2.checkpoint_id
		FROM checkpoint_runs r1
		JOIN checkpoint_runs r2 ON r1.job_id = r2.job_id AND r2.scope = ?
		WHERE r1.checkpoint_id = ? AND r1.sandbox_id = ? AND r2.sandbox_id = ? AND r2.phase = 'completed'
		LIMIT 1`, string(wantScope), ckptID, sandboxID, sandboxID).Scan(&pairedID)
	return pairedID, err
}

func (s *Service) loadCheckpointChunkSizes(ctx context.Context, ownerID, checkpointID string) (map[string]int64, error) {
	rows, err := s.db.DB().QueryContext(ctx,
		`SELECT chunk_id, size_bytes FROM chunk_refs WHERE owner_id = ? AND checkpoint_id = ?`,
		ownerID, checkpointID,
	)
	if err != nil {
		return nil, fmt.Errorf("load chunk_refs for %s: %w", checkpointID, err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]int64)
	for rows.Next() {
		var cid string
		var sz int64
		if err := rows.Scan(&cid, &sz); err != nil {
			return nil, err
		}
		out[cid] = sz
	}
	return out, rows.Err()
}

func (s *Service) verifyChunksExistInStore(ctx context.Context, ownerID string, ids []string) error {
	for start := 0; start < len(ids); start += checkBatchSize {
		end := min(start+checkBatchSize, len(ids))
		batch := ids[start:end]
		missing, err := s.blobs.Check(ctx, ownerID, batch)
		if err != nil {
			return fmt.Errorf("%w: store check failed: %w", ErrCheckpointMissing, err)
		}
		if len(missing) > 0 {
			return fmt.Errorf("%w: chunk %s missing from blob store (%d missing)", ErrCheckpointMissing, missing[0], len(missing))
		}
	}
	return nil
}

func readBlobBounded(ctx context.Context, blobs blobstore.BlobStore, ownerID, blobID string, maxBytes int64) ([]byte, error) {
	rc, err := blobs.Get(ctx, ownerID, blobID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	raw, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("%w: blob %s exceeds max %d bytes", ErrCheckpointMissing, blobID, maxBytes)
	}
	return raw, nil
}

func (s *Service) pinInflightChunks(ctx context.Context, jobID, ownerID string, chunks map[string]int64) error {
	if len(chunks) == 0 {
		return nil
	}
	nowNS := s.now().UnixNano()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO inflight_run_chunks (job_id, owner_id, chunk_id, size_bytes, created_at)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(job_id, owner_id, chunk_id) DO UPDATE SET
				size_bytes = CASE WHEN excluded.size_bytes > 0 THEN excluded.size_bytes ELSE inflight_run_chunks.size_bytes END`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()
		for cid, sz := range chunks {
			if _, err := stmt.ExecContext(ctx, jobID, ownerID, cid, sz, nowNS); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) resolveKeyProvider() (keys.KeyProvider, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.keys != nil {
		return s.keys, nil
	}
	if s.keyProviderFunc == nil {
		return nil, fmt.Errorf("%w: key provider unavailable", ErrInvalidRequest)
	}
	kp, err := s.keyProviderFunc()
	if err != nil {
		return nil, fmt.Errorf("init key provider: %w", err)
	}
	s.keys = kp
	return kp, nil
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

func (s *Service) fault(phase, jobID string) error {
	if s.faultHook != nil {
		return s.faultHook(phase, jobID)
	}
	return nil
}

type defaultCapacityChecker struct {
	cfg       *config.Config
	sandboxes *sandbox.Manager
}

func (d *defaultCapacityChecker) CheckAdmission(ctx context.Context, lim sandbox.Limits) error {
	if d.cfg.Sched.MaxSandboxes > 0 {
		cnt, err := d.sandboxes.CountActiveSandboxes(ctx)
		if err != nil {
			return err
		}
		if cnt >= d.cfg.Sched.MaxSandboxes {
			return fmt.Errorf("%w: active sandbox count %d reached sched.max_sandboxes (%d)", ErrCapacityExceeded, cnt, d.cfg.Sched.MaxSandboxes)
		}
	}
	memTotalMB, diskTotalMB, diskFreeMB := host.ProbeResources(d.cfg)
	if diskTotalMB > 0 && d.cfg.Sched.DiskFreeWatermarkPct > 0 {
		freePct := (float64(diskFreeMB) / float64(diskTotalMB)) * 100.0
		if freePct < float64(d.cfg.Sched.DiskFreeWatermarkPct) {
			return fmt.Errorf("%w: host disk free %.1f%% below minimum watermark %d%%", ErrCapacityExceeded, freePct, d.cfg.Sched.DiskFreeWatermarkPct)
		}
	}
	if memTotalMB > 0 && d.cfg.Sched.MemCommitRatio > 0 && lim.MemoryMB > 0 {
		maxSingle := int64(float64(memTotalMB) * d.cfg.Sched.MemCommitRatio)
		if lim.MemoryMB > maxSingle {
			return fmt.Errorf("%w: requested memory_mb %d exceeds host admission cap %d", ErrCapacityExceeded, lim.MemoryMB, maxSingle)
		}
	}
	return nil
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

func mapSandboxLookupErr(err error) error {
	if errors.Is(err, sandbox.ErrNotFound) {
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	}
	if errors.Is(err, sandbox.ErrInvalidSpec) || errors.Is(err, sandbox.ErrLimitExceeded) {
		return fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if errors.Is(err, sandbox.ErrConflict) || errors.Is(err, sandbox.ErrAlreadyExists) {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return err
}

func newCheckpointID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "ckpt_" + hex.EncodeToString(b[:])
}

func cloneEnvMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func totalStoredBytes(m map[string]int64) int64 {
	var sum int64
	for _, sz := range m {
		if sz > 0 {
			sum += sz
		}
	}
	return sum
}
