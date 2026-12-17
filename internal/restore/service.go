package restore

import (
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
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

const (
	defaultParallelism    = 4
	defaultMaxRetries     = 3
	defaultRetryBaseDelay = 50 * time.Millisecond
)

// SandboxLookup resolves persisted sandbox records and directories.
type SandboxLookup interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	SandboxDir(id string) (string, error)
}

// QuotaEnsurer re-applies project IDs and rebalances disk limits after restore swap.
type QuotaEnsurer interface {
	EnsureSandbox(ctx context.Context, sb *sandbox.Sandbox) error
}

// OwnerLocker acquires a shared per-owner lock so GC never runs concurrently
// with restore/hydrate jobs of the same owner.
type OwnerLocker interface {
	RLockOwner(ownerID string) func()
}

// Options configures a restore Service.
type Options struct {
	DB              *store.Store
	BlobStore       blobstore.BlobStore
	Keys            keys.KeyProvider
	KeyProviderFunc func() (keys.KeyProvider, error)
	Sandboxes       SandboxLookup
	Quota           QuotaEnsurer
	OwnerLocker     OwnerLocker
	FSLocks         sandbox.FSWriterLocker
	WriteTracker    sandbox.FSWriteTracker
	Bus             *events.Bus
	Runner          *jobs.Runner
	Cipher          crypto.CipherID
	Parallelism     int
	MaxRetries      int
	RetryBaseDelay  time.Duration
	UsernsSize      uint32
	Logger          *slog.Logger
	FaultHook       func(phase, sandboxID string) error
}

// Service manages verified, atomic checkpoint restores and cold hydrations.
type Service struct {
	db              *store.Store
	blobs           blobstore.BlobStore
	keys            keys.KeyProvider
	keyProviderFunc func() (keys.KeyProvider, error)
	sandboxes       SandboxLookup
	quota           QuotaEnsurer
	ownerLocker     OwnerLocker
	fsLocks         sandbox.FSWriterLocker
	writeTracker    sandbox.FSWriteTracker
	bus             *events.Bus
	runner          *jobs.Runner
	sealer          *crypto.Sealer
	watermarks      *manifest.WatermarkStore
	parallelism     int
	maxRetries      int
	retryBaseDelay  time.Duration
	usernsSize      uint32
	logger          *slog.Logger
	faultHook       func(phase, sandboxID string) error

	keyMu sync.Mutex
	sbMu  sync.Mutex
	sb    map[string]*sync.Mutex
}

// NewService validates opts and constructs a restore Service.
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
	wm, err := manifest.NewWatermarkStore(opts.DB)
	if err != nil {
		return nil, err
	}

	parallelism := opts.Parallelism
	if parallelism <= 0 {
		parallelism = defaultParallelism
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

	fsLocks := opts.FSLocks
	writeTracker := opts.WriteTracker
	if fsLocks == nil {
		if fl, ok := opts.Sandboxes.(sandbox.FSWriterLocker); ok {
			fsLocks = fl
		}
	}
	if writeTracker == nil {
		if wt, ok := opts.Sandboxes.(sandbox.FSWriteTracker); ok {
			writeTracker = wt
		}
	}
	if fsLocks == nil || writeTracker == nil {
		localLocks := sandbox.NewFSWriterLocks()
		if fsLocks == nil {
			fsLocks = localLocks
		}
		if writeTracker == nil {
			writeTracker = localLocks
		}
	}

	return &Service{
		db:              opts.DB,
		blobs:           opts.BlobStore,
		keys:            opts.Keys,
		keyProviderFunc: opts.KeyProviderFunc,
		sandboxes:       opts.Sandboxes,
		quota:           opts.Quota,
		ownerLocker:     opts.OwnerLocker,
		fsLocks:         fsLocks,
		writeTracker:    writeTracker,
		bus:             opts.Bus,
		runner:          opts.Runner,
		sealer:          sealer,
		watermarks:      wm,
		parallelism:     parallelism,
		maxRetries:      maxRetries,
		retryBaseDelay:  retryBase,
		usernsSize:      manifest.NormalizeUsernsSize(opts.UsernsSize),
		logger:          logger,
		faultHook:       opts.FaultHook,
		sb:              make(map[string]*sync.Mutex),
	}, nil
}

// RegisterJobHandlers registers checkpoint.restore with runner before runner.Start.
func (s *Service) RegisterJobHandlers(runner *jobs.Runner) {
	if runner == nil {
		return
	}
	s.runner = runner
	runner.Register(JobKindRestore, s.runJob)
}

// Reconcile cleans up leftover pre-swap staging directories and completes any
// interrupted post-swap cleanup/quota enforcement across crashes.
func (s *Service) Reconcile(ctx context.Context) error {
	rows, err := s.db.DB().QueryContext(
		ctx,
		`SELECT job_id, sandbox_id, owner_id, checkpoint_id, scope, phase, stage_rel, old_stage_rel, force
		 FROM restore_runs
		 WHERE phase NOT IN (?, ?)`,
		PhaseCompleted, PhaseFailed,
	)
	if err != nil {
		return fmt.Errorf("restore: reconcile query: %w", err)
	}
	type staleRun struct {
		jobID, sandboxID, ownerID, ckptID, scope, phase, stageRel, oldStageRel string
		force                                                                  int
	}
	var stale []staleRun
	for rows.Next() {
		var r staleRun
		if sErr := rows.Scan(&r.jobID, &r.sandboxID, &r.ownerID, &r.ckptID, &r.scope, &r.phase, &r.stageRel, &r.oldStageRel, &r.force); sErr != nil {
			_ = rows.Close()
			return sErr
		}
		stale = append(stale, r)
	}
	if rErr := rows.Err(); rErr != nil {
		_ = rows.Close()
		return rErr
	}
	_ = rows.Close()

	var firstErr error
	for _, r := range stale {
		sbDir, dErr := s.sandboxes.SandboxDir(r.sandboxID)
		if dErr != nil {
			if firstErr == nil {
				firstErr = dErr
			}
			continue
		}
		unlockFS := s.fsLocks.LockFSWriter(r.sandboxID)
		if r.phase == PhaseSwap || r.phase == PhaseCleanup {
			if r.oldStageRel != "" {
				_ = cleanupSubdirRooted(sbDir, r.oldStageRel)
			}
			if r.stageRel != "" {
				_ = cleanupSubdirRooted(sbDir, r.stageRel)
			}
			sb, gErr := s.sandboxes.Get(ctx, r.sandboxID)
			if gErr == nil && s.quota != nil && sb.State != sandbox.StateHydrating {
				if qErr := s.quota.EnsureSandbox(ctx, sb); qErr != nil && firstErr == nil {
					firstErr = qErr
				}
			}
			if s.writeTracker != nil {
				s.writeTracker.MarkFSWrite(r.sandboxID)
			}
			_, _ = s.db.DB().ExecContext(
				ctx,
				`DELETE FROM snapshot_file_index WHERE sandbox_id = ? AND kind = ?`,
				r.sandboxID, r.scope,
			)
			_, _ = s.db.DB().ExecContext(
				ctx,
				`UPDATE restore_runs SET phase = ?, updated_at = ? WHERE job_id = ?`,
				PhaseCompleted, time.Now().UTC().UnixNano(), r.jobID,
			)
			unlockFS()
			continue
		}

		// Pre-swap crash: remove leftover staging directories without touching live target.
		if r.stageRel != "" {
			_ = cleanupSubdirRooted(sbDir, r.stageRel)
		}
		if r.oldStageRel != "" {
			_ = cleanupSubdirRooted(sbDir, r.oldStageRel)
		}
		// Synchronous hydrate runs (hydrate_*) and non-resumable runs have no active jobs row.
		if strings.HasPrefix(r.jobID, "hydrate_") || strings.HasPrefix(r.jobID, "sync_") {
			_, _ = s.db.DB().ExecContext(
				ctx,
				`UPDATE restore_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE job_id = ?`,
				PhaseFailed, "interrupted synchronous hydrate on daemon restart", time.Now().UTC().UnixNano(), r.jobID,
			)
		} else {
			var active int
			if qErr := s.db.DB().QueryRowContext(
				ctx,
				`SELECT COUNT(*) FROM jobs WHERE id = ? AND status IN ('queued', 'running')`,
				r.jobID,
			).Scan(&active); qErr == nil && active == 0 {
				_, _ = s.db.DB().ExecContext(
					ctx,
					`UPDATE restore_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE job_id = ?`,
					PhaseFailed, "restore job no longer active on daemon restart", time.Now().UTC().UnixNano(), r.jobID,
				)
			}
		}
		unlockFS()
	}
	return firstErr
}

type restorePayload struct {
	SandboxID    string  `json:"sandbox_id"`
	CheckpointID string  `json:"checkpoint_id"`
	Request      Request `json:"request"`
}

type checkpointRow struct {
	id, sandboxID, ownerID, scope, manifestBlobID, manifestSHA256, parentManifestHash, treeSummaryHash, status string
	seq                                                                                                        uint64
}

// RestoreAsync validates preconditions and queues an asynchronous verified restore job.
func (s *Service) RestoreAsync(
	ctx context.Context,
	sandboxID, checkpointID string,
	req Request,
	idempotencyKey string,
) (jobs.Job, error) {
	if strings.TrimSpace(sandboxID) == "" || strings.TrimSpace(checkpointID) == "" {
		return jobs.Job{}, fmt.Errorf("%w: sandbox id and checkpoint id are required", ErrInvalidRequest)
	}
	req.Normalize()

	if s.runner == nil {
		return jobs.Job{}, fmt.Errorf("%w: job runner is not configured", ErrUnavailable)
	}

	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return jobs.Job{}, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return jobs.Job{}, err
	}
	if sb.State != sandbox.StateStopped && sb.State != sandbox.StateCold {
		return jobs.Job{}, fmt.Errorf("%w: sandbox %s must be stopped or cold before restore (current state %s)", ErrConflict, sb.ID, sb.State)
	}

	cp, err := s.loadCheckpointRow(ctx, sb.ID, sb.OwnerID, checkpointID)
	if err != nil {
		return jobs.Job{}, err
	}
	if cp.status != "completed" {
		return jobs.Job{}, fmt.Errorf("%w: checkpoint %s is not completed (%s)", ErrConflict, checkpointID, cp.status)
	}

	idemKey := strings.TrimSpace(idempotencyKey)
	payload := restorePayload{
		SandboxID:    sb.ID,
		CheckpointID: cp.id,
		Request:      req,
	}
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return jobs.Job{}, err
	}
	reqHash := sha256Hex(rawPayload)

	var keyHash string
	if idemKey != "" {
		keyHash = sha256Hex([]byte(idemKey))
		var existingJobID, existingReqHash string
		qErr := s.db.DB().QueryRowContext(
			ctx,
			`SELECT job_id, req_hash FROM restore_idempotency WHERE sandbox_id = ? AND key_hash = ?`,
			sb.ID, keyHash,
		).Scan(&existingJobID, &existingReqHash)
		if qErr == nil {
			if existingReqHash != reqHash {
				return jobs.Job{}, fmt.Errorf("%w: Idempotency-Key reused with different restore parameters", ErrConflict)
			}
			job, jErr := s.runner.Get(ctx, existingJobID)
			if jErr == nil {
				return job, nil
			}
		} else if !errors.Is(qErr, sql.ErrNoRows) {
			return jobs.Job{}, qErr
		}
	}

	job, err := s.runner.Submit(ctx, jobs.SubmitRequest{
		Kind:      JobKindRestore,
		OwnerID:   sb.OwnerID,
		SandboxID: sb.ID,
		Payload:   rawPayload,
	})
	if err != nil {
		return jobs.Job{}, err
	}

	if keyHash != "" {
		_, _ = s.db.DB().ExecContext(
			ctx,
			`INSERT INTO restore_idempotency (sandbox_id, key_hash, job_id, req_hash, created_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(sandbox_id, key_hash) DO NOTHING`,
			sb.ID, keyHash, job.ID, reqHash, time.Now().UTC().UnixNano(),
		)
	}
	return job, nil
}

type hydrateReporter struct {
	job jobs.Job
	svc *Service
	sb  *sandbox.Sandbox
}

func (r *hydrateReporter) Job() jobs.Job { return r.job }
func (r *hydrateReporter) Progress(ctx context.Context, pct int, msg string) error {
	r.job.ProgressPct = pct
	r.job.ProgressMsg = msg
	if r.svc != nil && r.sb != nil {
		r.svc.emitEvent(ctx, events.EventHydrateProgress, r.sb.OwnerID, r.sb.ID, r.job.ID, map[string]any{
			"operation":    "hydrate",
			"progress_pct": pct,
			"message":      msg,
		})
	}
	return nil
}

// HydrateCheckpoint synchronously restores checkpointID into sandboxID while the sandbox
// is in StateHydrating (used by Controller.Hydrate and auto-hydrate in Controller.Start).
func (s *Service) HydrateCheckpoint(ctx context.Context, sandboxID, checkpointID string) (Result, error) {
	if strings.TrimSpace(sandboxID) == "" || strings.TrimSpace(checkpointID) == "" {
		return Result{}, fmt.Errorf("%w: sandbox id and checkpoint id are required", ErrInvalidRequest)
	}
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return Result{}, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return Result{}, err
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	rep := &hydrateReporter{
		job: jobs.Job{
			ID:        "hydrate_" + hex.EncodeToString(rnd[:]),
			Kind:      JobKindRestore,
			OwnerID:   sb.OwnerID,
			SandboxID: sb.ID,
			Status:    jobs.StatusRunning,
		},
		svc: s,
		sb:  sb,
	}
	payload := restorePayload{
		SandboxID:    sb.ID,
		CheckpointID: checkpointID,
		Request:      Request{Actor: "hydrate"},
	}
	return s.executeRestore(ctx, payload, rep, true)
}

func (s *Service) runJob(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
	var payload restorePayload
	if err := json.Unmarshal(rep.Job().Payload, &payload); err != nil {
		return nil, fmt.Errorf("%w: decode job payload: %w", ErrInvalidRequest, err)
	}
	payload.Request.Normalize()
	res, err := s.executeRestore(ctx, payload, rep, false)
	if err != nil {
		return nil, err
	}
	return marshalResult(res)
}

func (s *Service) executeRestore(ctx context.Context, payload restorePayload, rep jobs.Reporter, allowHydrating bool) (Result, error) {
	sbInit, err := s.sandboxes.Get(ctx, payload.SandboxID)
	if err != nil {
		return Result{}, err
	}
	if s.ownerLocker != nil && sbInit.OwnerID != "" {
		unlockOwner := s.ownerLocker.RLockOwner(sbInit.OwnerID)
		defer unlockOwner()
	}

	unlock := s.lockSandbox(payload.SandboxID)
	defer unlock()

	jobID := rep.Job().ID
	var (
		sb                             *sandbox.Sandbox
		sbDir                          string
		cp                             checkpointRow
		scope                          manifest.ScopeKind
		stageName, oldStageName, phase string
	)
	unlockInitFS := s.fsLocks.LockFSWriter(payload.SandboxID)
	sb, err = s.sandboxes.Get(ctx, payload.SandboxID)
	if err != nil {
		unlockInitFS()
		return Result{}, err
	}
	validState := sb.State == sandbox.StateStopped || sb.State == sandbox.StateCold || (allowHydrating && sb.State == sandbox.StateHydrating)
	if !validState {
		unlockInitFS()
		return Result{}, fmt.Errorf("%w: sandbox %s must be stopped or cold before restore (state %s)", ErrConflict, sb.ID, sb.State)
	}
	sbDir, err = s.sandboxes.SandboxDir(sb.ID)
	if err != nil {
		unlockInitFS()
		return Result{}, err
	}

	cp, err = s.loadCheckpointRow(ctx, sb.ID, sb.OwnerID, payload.CheckpointID)
	if err != nil {
		unlockInitFS()
		return Result{}, err
	}
	if cp.status != "completed" {
		unlockInitFS()
		return Result{}, fmt.Errorf("%w: checkpoint %s is not completed (%s)", ErrConflict, payload.CheckpointID, cp.status)
	}
	scope = manifest.ScopeKind(cp.scope)
	if err := manifest.ValidateScopeKind(scope); err != nil {
		unlockInitFS()
		return Result{}, fmt.Errorf("%w: invalid checkpoint scope %q", ErrCorrupt, cp.scope)
	}

	stageName, oldStageName, phase, err = s.initOrLoadRun(ctx, jobID, sb, cp.id, scope, payload.Request.Force)
	unlockInitFS()
	if err != nil {
		return Result{}, err
	}

	swapped := false
	failRun := func(err error, emitCorrupt bool) (Result, error) {
		if swapped {
			_ = s.updateRunPhase(ctx, jobID, PhaseCleanup, err.Error())
		} else {
			_ = s.updateRunPhase(ctx, jobID, PhaseFailed, err.Error())
		}
		if emitCorrupt {
			s.emitEvent(ctx, events.EventCheckpointCorrupt, sb.OwnerID, sb.ID, jobID, map[string]any{
				"checkpoint_id": cp.id,
				"scope":         scope,
			})
		} else {
			s.emitEvent(ctx, events.EventCheckpointFailed, sb.OwnerID, sb.ID, jobID, map[string]any{
				"operation":     "restore",
				"checkpoint_id": cp.id,
				"scope":         scope,
				"error":         err.Error(),
			})
		}
		return Result{}, err
	}

	kp, err := s.resolveKeyProvider()
	if err != nil {
		return failRun(err, false)
	}

	_ = rep.Progress(ctx, 10, fmt.Sprintf("verifying %s manifest", scope))
	_ = s.updateRunPhase(ctx, jobID, PhaseVerify, "")
	if err := s.fault(PhaseVerify, sb.ID); err != nil {
		return failRun(err, false)
	}

	// Fetch and open manifest root strictly against sb.OwnerID + sb.ID + scope + sha256,
	// resolving the exact historical key_version matching the sealed blob's header KeyID.
	sealedRoot, err := s.fetchBlobWithRetry(ctx, sb.OwnerID, cp.manifestBlobID)
	if err != nil {
		return failRun(err, false)
	}
	rootKeyID, err := crypto.ExtractKeyID(sealedRoot)
	if err != nil {
		s.logger.Error("restore manifest root header invalid",
			slog.String("sandbox_id", sb.ID),
			slog.String("checkpoint_id", cp.id),
			slog.String("detail", err.Error()),
		)
		return failRun(ErrCorrupt, true)
	}
	manKey, err := keys.ResolveKeyByID(ctx, kp, sb.OwnerID, keys.PurposeManifest, rootKeyID)
	if err != nil {
		s.logger.Error("restore manifest root key resolution failed",
			slog.String("sandbox_id", sb.ID),
			slog.String("checkpoint_id", cp.id),
			slog.String("key_id", rootKeyID),
			slog.String("detail", err.Error()),
		)
		return failRun(ErrCorrupt, true)
	}
	defer manKey.Zeroize()

	encKey, err := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeEnc, manKey.KeyVersion)
	if err != nil {
		return failRun(err, false)
	}
	defer encKey.Zeroize()
	idKey, err := kp.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, manKey.KeyVersion)
	if err != nil {
		return failRun(err, false)
	}
	defer idKey.Zeroize()

	var chunkKeyMu sync.Mutex
	encKeyCache := map[string]keys.DerivedKey{encKey.KeyID: encKey}
	idKeyCache := map[uint32]keys.DerivedKey{manKey.KeyVersion: idKey}
	defer func() {
		chunkKeyMu.Lock()
		for k, dk := range encKeyCache {
			if k != encKey.KeyID {
				dk.Zeroize()
			}
		}
		for ver, dk := range idKeyCache {
			if ver != manKey.KeyVersion {
				dk.Zeroize()
			}
		}
		chunkKeyMu.Unlock()
	}()
	resolveChunkKeys := func(kCtx context.Context, chunkKeyID string) (keys.DerivedKey, keys.DerivedKey, error) {
		chunkKeyMu.Lock()
		defer chunkKeyMu.Unlock()
		eKey, okEnc := encKeyCache[chunkKeyID]
		if !okEnc {
			var rErr error
			eKey, rErr = keys.ResolveKeyByID(kCtx, kp, sb.OwnerID, keys.PurposeEnc, chunkKeyID)
			if rErr != nil {
				return keys.DerivedKey{}, keys.DerivedKey{}, rErr
			}
			encKeyCache[chunkKeyID] = eKey
		}
		iKey, okID := idKeyCache[eKey.KeyVersion]
		if !okID {
			var rErr error
			iKey, rErr = kp.GetOwnerKey(kCtx, sb.OwnerID, keys.PurposeID, eKey.KeyVersion)
			if rErr != nil {
				return keys.DerivedKey{}, keys.DerivedKey{}, rErr
			}
			idKeyCache[eKey.KeyVersion] = iKey
		}
		return eKey, iKey, nil
	}

	root, rootSHA256, err := manifest.OpenRoot(s.sealer, manKey, sb.OwnerID, sb.ID, scope, cp.manifestBlobID, cp.manifestSHA256, sealedRoot)
	if err != nil {
		s.logger.Error("restore manifest root verification failed",
			slog.String("sandbox_id", sb.ID),
			slog.String("checkpoint_id", cp.id),
			slog.String("detail", err.Error()),
		)
		return failRun(ErrCorrupt, true)
	}
	if root.Seq != cp.seq || root.ParentManifestHash != cp.parentManifestHash {
		s.logger.Error("restore manifest metadata does not match DB checkpoint record",
			slog.String("sandbox_id", sb.ID),
			slog.String("checkpoint_id", cp.id),
			slog.Uint64("root_seq", root.Seq),
			slog.Uint64("db_seq", cp.seq),
		)
		return failRun(ErrCorrupt, true)
	}

	// Check rollback / fork policy BEFORE downloading any data chunks (non-mutating check).
	if err := s.watermarks.Check(ctx, sb.ID, scope, root.Seq, rootSHA256, root.ParentManifestHash, payload.Request.Force); err != nil {
		if errors.Is(err, manifest.ErrRollbackDetected) || errors.Is(err, manifest.ErrForkDetected) {
			return failRun(fmt.Errorf("%w: %w", ErrRollbackDetected, err), false)
		}
		return failRun(err, false)
	}

	// Check allocated disk budget in materializeAndSwap (sparse holes do not consume XFS quota blocks).
	var maxBytes int64
	if sb.Limits.DiskMB > 0 {
		maxBytes = sb.Limits.DiskMB * 1024 * 1024
	}

	targetName := "home"
	resetWorkDir := false
	if scope == manifest.ScopeSystem {
		targetName = "upper"
		resetWorkDir = true
	}

	// If resuming after atomic swap completed on a previous interrupted run, finish cleanup only.
	if phase == PhaseSwap || phase == PhaseCleanup {
		unlockResumeFS := s.fsLocks.LockFSWriter(sb.ID)
		_ = cleanupSubdirRooted(sbDir, oldStageName)
		_ = cleanupSubdirRooted(sbDir, stageName)
		if err := s.finalizeRestoreState(ctx, jobID, sb, cp.id, scope, root.Seq, rootSHA256, root.ParentManifestHash, payload.Request); err != nil {
			unlockResumeFS()
			return failRun(err, false)
		}
		unlockResumeFS()
		_ = rep.Progress(ctx, 100, "completed")
		return Result{
			CheckpointID:    cp.id,
			SandboxID:       sb.ID,
			Scope:           scope,
			Seq:             root.Seq,
			TreeSummaryHash: root.TreeSummaryHash,
			EntriesRestored: root.EntryCount,
			BytesRestored:   int64(root.TotalDataBytes), //nolint:gosec // bounded
		}, nil
	}

	_ = rep.Progress(ctx, 30, fmt.Sprintf("materializing %s staging tree", scope))
	_ = s.updateRunPhase(ctx, jobID, PhaseMaterialize, "")
	if err := s.fault(PhaseMaterialize, sb.ID); err != nil {
		return failRun(err, false)
	}

	var unlockSwapFS func()
	defer func() {
		if unlockSwapFS != nil {
			unlockSwapFS()
		}
	}()

	stats, corruptDetected, err := materializeAndSwap(ctx, materializeRequest{
		sandboxDir:       sbDir,
		sandboxID:        sb.ID,
		ownerID:          sb.OwnerID,
		scope:            scope,
		stageName:        stageName,
		oldStageName:     oldStageName,
		targetName:       targetName,
		uidBase:          sb.UsernsUIDBase,
		homeUID:          sb.UID,
		usernsSize:       s.usernsSize,
		maxBytes:         maxBytes,
		parallelism:      s.parallelism,
		root:             root,
		sealer:           s.sealer,
		encKey:           encKey,
		idKey:            idKey,
		manKey:           manKey,
		resolveChunkKeys: resolveChunkKeys,
		fetchChunk: func(fCtx context.Context, chunkID string) ([]byte, error) {
			return s.fetchBlobWithRetry(fCtx, sb.OwnerID, chunkID)
		},
		beforeSwap: func() {
			unlockSwapFS = s.fsLocks.LockFSWriter(sb.ID)
		},
		markSwapped: func() error {
			swapped = true
			return s.updateRunPhase(ctx, jobID, PhaseSwap, "")
		},
		faultHook:    s.faultHook,
		logger:       s.logger,
		resetWorkDir: resetWorkDir,
	})
	if err != nil {
		return failRun(err, corruptDetected)
	}

	_ = rep.Progress(ctx, 90, "updating quota and watermark")
	_ = s.updateRunPhase(ctx, jobID, PhaseCleanup, "")
	if err := s.finalizeRestoreState(ctx, jobID, sb, cp.id, scope, root.Seq, rootSHA256, root.ParentManifestHash, payload.Request); err != nil {
		return failRun(err, false)
	}
	if unlockSwapFS != nil {
		unlockSwapFS()
		unlockSwapFS = nil
	}

	s.emitEvent(ctx, events.EventHydrateProgress, sb.OwnerID, sb.ID, jobID, map[string]any{
		"operation":         "restore",
		"checkpoint_id":     cp.id,
		"scope":             scope,
		"seq":               root.Seq,
		"tree_summary_hash": root.TreeSummaryHash,
		"entries_restored":  stats.entriesRestored,
		"bytes_restored":    stats.bytesRestored,
		"progress_pct":      100,
	})
	_ = rep.Progress(ctx, 100, "completed")

	return Result{
		CheckpointID:    cp.id,
		SandboxID:       sb.ID,
		Scope:           scope,
		Seq:             root.Seq,
		TreeSummaryHash: root.TreeSummaryHash,
		EntriesRestored: stats.entriesRestored,
		BytesRestored:   stats.bytesRestored,
	}, nil
}

func (s *Service) finalizeRestoreState(
	ctx context.Context,
	jobID string,
	sb *sandbox.Sandbox,
	checkpointID string,
	scope manifest.ScopeKind,
	seq uint64,
	rootSHA256, parentHash string,
	req Request,
) error {
	if err := s.watermarks.VerifyAndAdvance(ctx, sb.ID, sb.OwnerID, scope, seq, rootSHA256, parentHash, req.Force, req.Actor); err != nil {
		if errors.Is(err, manifest.ErrRollbackDetected) || errors.Is(err, manifest.ErrForkDetected) {
			return fmt.Errorf("%w: %w", ErrRollbackDetected, err)
		}
		return err
	}
	if s.quota != nil {
		if err := s.quota.EnsureSandbox(ctx, sb); err != nil {
			return fmt.Errorf("restore: enforce quota after swap: %w", err)
		}
	}
	if s.writeTracker != nil {
		s.writeTracker.MarkFSWrite(sb.ID)
	}
	nowNs := time.Now().UTC().UnixNano()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM snapshot_file_index WHERE sandbox_id = ? AND kind = ?`, sb.ID, string(scope)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sandboxes SET last_checkpoint_id = ?, updated_at = ? WHERE id = ?`, checkpointID, nowNs, sb.ID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE restore_runs SET phase = ?, error_msg = '', updated_at = ? WHERE job_id = ?`, PhaseCompleted, nowNs, jobID)
		return err
	})
}

func (s *Service) loadCheckpointRow(ctx context.Context, sandboxID, ownerID, checkpointID string) (checkpointRow, error) {
	var cp checkpointRow
	var seqInt int64
	err := s.db.DB().QueryRowContext(
		ctx,
		`SELECT id, sandbox_id, owner_id, seq, scope, manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash, status
		 FROM checkpoints WHERE id = ? AND sandbox_id = ?`,
		checkpointID, sandboxID,
	).Scan(&cp.id, &cp.sandboxID, &cp.ownerID, &seqInt, &cp.scope, &cp.manifestBlobID, &cp.manifestSHA256, &cp.parentManifestHash, &cp.treeSummaryHash, &cp.status)
	if errors.Is(err, sql.ErrNoRows) {
		return checkpointRow{}, fmt.Errorf("%w: checkpoint %s not found", ErrNotFound, checkpointID)
	}
	if err != nil {
		return checkpointRow{}, err
	}
	if cp.ownerID != ownerID || seqInt <= 0 {
		// Return opaque NotFound so ownership boundaries are never probed.
		return checkpointRow{}, fmt.Errorf("%w: checkpoint %s not found", ErrNotFound, checkpointID)
	}
	cp.seq = uint64(seqInt) //nolint:gosec // checked > 0
	return cp, nil
}

func (s *Service) initOrLoadRun(
	ctx context.Context,
	jobID string,
	sb *sandbox.Sandbox,
	checkpointID string,
	scope manifest.ScopeKind,
	force bool,
) (stageName, oldStageName, phase string, err error) {
	err = s.db.DB().QueryRowContext(
		ctx,
		`SELECT stage_rel, old_stage_rel, phase FROM restore_runs WHERE job_id = ?`,
		jobID,
	).Scan(&stageName, &oldStageName, &phase)
	if err == nil {
		return stageName, oldStageName, phase, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", "", "", err
	}

	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	tok := hex.EncodeToString(rnd[:])
	stageName = ".restore-stage-" + string(scope) + "-" + tok
	oldStageName = ".restore-old-" + string(scope) + "-" + tok
	forceInt := 0
	if force {
		forceInt = 1
	}
	if _, err := s.db.DB().ExecContext(
		ctx,
		`INSERT INTO restore_runs (
			job_id, sandbox_id, owner_id, checkpoint_id, scope, phase, stage_rel, old_stage_rel, force, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		jobID, sb.ID, sb.OwnerID, checkpointID, string(scope), PhasePrepare, stageName, oldStageName, forceInt, time.Now().UTC().UnixNano(),
	); err != nil {
		return "", "", "", fmt.Errorf("restore: insert run row: %w", err)
	}
	return stageName, oldStageName, PhasePrepare, nil
}

func (s *Service) updateRunPhase(ctx context.Context, jobID, phase, errMsg string) error {
	_, err := s.db.DB().ExecContext(
		ctx,
		`UPDATE restore_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE job_id = ?`,
		phase, errMsg, time.Now().UTC().UnixNano(), jobID,
	)
	return err
}

func (s *Service) fetchBlobWithRetry(ctx context.Context, ownerID, blobID string) ([]byte, error) {
	var data []byte
	var lastErr error
	for attempt := 0; attempt <= s.maxRetries; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		rc, err := s.blobs.Get(ctx, ownerID, blobID)
		if err == nil {
			limited := io.LimitReader(rc, crypto.HardMaxPlaintextSize+4096+1)
			raw, rErr := io.ReadAll(limited)
			_ = rc.Close()
			if rErr == nil {
				if int64(len(raw)) > crypto.HardMaxPlaintextSize+4096 {
					return nil, ErrCorrupt
				}
				data = raw
				return data, nil
			}
			err = rErr
		}
		lastErr = err
		if !errors.Is(err, blobstore.ErrRetryable) || attempt == s.maxRetries {
			break
		}
		delay := s.retryBaseDelay << min(attempt, 5)
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
	if errors.Is(lastErr, blobstore.ErrNotFound) {
		return nil, fmt.Errorf("%w: referenced blob missing", ErrCorrupt)
	}
	return nil, lastErr
}

func (s *Service) resolveKeyProvider() (keys.KeyProvider, error) {
	if s.keys != nil {
		return s.keys, nil
	}
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.keys != nil {
		return s.keys, nil
	}
	kp, err := s.keyProviderFunc()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	s.keys = kp
	return kp, nil
}

func (s *Service) lockSandbox(sandboxID string) func() {
	s.sbMu.Lock()
	mu, ok := s.sb[sandboxID]
	if !ok {
		mu = &sync.Mutex{}
		s.sb[sandboxID] = mu
	}
	s.sbMu.Unlock()
	mu.Lock()
	return mu.Unlock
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
	_, _ = s.bus.Publish(context.WithoutCancel(ctx), events.Event{
		Type:      evType,
		OwnerID:   ownerID,
		SandboxID: sandboxID,
		JobID:     jobID,
		Payload:   raw,
	})
}

func marshalResult(res Result) (json.RawMessage, error) {
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
