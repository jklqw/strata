package rebase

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
	"github.com/jklqw/strata/internal/images"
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
	phaseApplying   = "applying"
	phaseFailed     = "failed"

	checkBatchSize = 1000
	refKindRebase  = "rebase_job"
)

// ImageResolver inspects registered image manifests and SBOM packages.
type ImageResolver interface {
	Inspect(ctx context.Context, rawRef string) (images.Details, error)
}

// OwnerLocker acquires a shared per-owner lock so GC never deletes referenced chunks mid-rebase.
type OwnerLocker interface {
	RLockOwner(ownerID string) func()
}

// CapacityChecker checks host resource availability before creating a rebased sandbox.
type CapacityChecker interface {
	Check(ctx context.Context, cfg config.SchedConfig, req sandbox.Limits) error
}

// ExecArgs configures an argv-only command executed inside the rebased sandbox.
type ExecArgs struct {
	User     string
	Args     []string
	Env      []string
	TimeoutS int
}

// ExecOutput holds exit status and bounded captured output from SandboxExecutor.Exec.
type ExecOutput struct {
	ExitCode  int
	Output    string
	Truncated bool
}

// SandboxExecutor starts, executes argv commands in, and stops the newly created sandbox.
type SandboxExecutor interface {
	Start(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error)
	Stop(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error)
	Exec(ctx context.Context, sandboxID string, req ExecArgs) (ExecOutput, error)
}

// Options configures the experimental rebase Service.
type Options struct {
	DB              *store.Store
	Config          *config.Config
	BlobStore       blobstore.BlobStore
	Keys            keys.KeyProvider
	KeyProviderFunc func() (keys.KeyProvider, error)
	Sandboxes       *sandbox.Manager
	Images          ImageResolver
	Executor        SandboxExecutor
	OwnerLocker     OwnerLocker
	Capacity        CapacityChecker
	Bus             *events.Bus
	Runner          *jobs.Runner
	Cipher          crypto.CipherID
	ZstdLevel       int
	Logger          *slog.Logger
	Now             func() time.Time
}

// Service implements EXPERIMENTAL clone-based rebasing onto a newer image version.
type Service struct {
	db              *store.Store
	cfg             *config.Config
	blobs           blobstore.BlobStore
	keys            keys.KeyProvider
	keyProviderFunc func() (keys.KeyProvider, error)
	sandboxes       *sandbox.Manager
	images          ImageResolver
	executor        SandboxExecutor
	ownerLocker     OwnerLocker
	capacity        CapacityChecker
	bus             *events.Bus
	runner          *jobs.Runner
	sealer          *crypto.Sealer
	compressor      *chunker.Compressor
	logger          *slog.Logger
	now             func() time.Time

	keyMu sync.Mutex
}

// Close releases internal zstd compressor resources.
func (s *Service) Close() error {
	if s == nil || s.compressor == nil {
		return nil
	}
	return s.compressor.Close()
}

type rebasePayload struct {
	SourceSandboxID string  `json:"source_sandbox_id"`
	Request         Request `json:"request"`
}

type defaultCapacityChecker struct {
	db  *store.Store
	cfg *config.Config
}

func (c defaultCapacityChecker) Check(ctx context.Context, sched config.SchedConfig, req sandbox.Limits) error {
	memTotalMB, diskTotalMB, diskFreeMB := host.ProbeResources(c.cfg)
	if diskTotalMB > 0 && sched.DiskFreeWatermarkPct > 0 {
		freePct := (float64(diskFreeMB) / float64(diskTotalMB)) * 100.0
		if freePct < float64(sched.DiskFreeWatermarkPct) {
			return fmt.Errorf("%w: host disk free %.1f%% below minimum watermark %d%%", ErrCapacityExceeded, freePct, sched.DiskFreeWatermarkPct)
		}
	}
	if sched.MaxSandboxes > 0 {
		var activeCount int
		if qErr := c.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sandboxes WHERE deleted_at IS NULL`).Scan(&activeCount); qErr == nil {
			if activeCount >= sched.MaxSandboxes {
				return fmt.Errorf("%w: active sandboxes %d reached max_sandboxes %d", ErrCapacityExceeded, activeCount, sched.MaxSandboxes)
			}
		}
	}
	if sched.MemCommitRatio > 0 && memTotalMB > 0 {
		var committedMem int64
		if qErr := c.db.DB().QueryRowContext(
			ctx,
			`SELECT COALESCE(SUM(json_extract(limits_json, '$.memory_mb')), 0) FROM sandboxes WHERE deleted_at IS NULL`,
		).Scan(&committedMem); qErr == nil {
			budget := int64(float64(memTotalMB) * sched.MemCommitRatio)
			if committedMem+req.MemoryMB > budget {
				return fmt.Errorf("%w: committed memory %d + %d MiB exceeds budget %d MiB", ErrCapacityExceeded, committedMem, req.MemoryMB, budget)
			}
		}
	}
	return nil
}

// NewService constructs a validated experimental rebase Service.
func NewService(opts Options) (*Service, error) {
	if opts.DB == nil || opts.Config == nil || opts.BlobStore == nil || opts.Sandboxes == nil || opts.Images == nil {
		return nil, fmt.Errorf("%w: db, config, blobstore, sandboxes, and images are required", ErrInvalidRequest)
	}
	if opts.Keys == nil && opts.KeyProviderFunc == nil {
		return nil, fmt.Errorf("%w: key provider or KeyProviderFunc is required", ErrInvalidRequest)
	}
	cipherID := opts.Cipher
	if cipherID == 0 {
		cipherID = crypto.CipherXChaCha20Poly1305
	}
	sealer, err := crypto.NewSealer(crypto.WithCipher(cipherID))
	if err != nil {
		return nil, err
	}
	zstdLevel := opts.ZstdLevel
	if zstdLevel <= 0 {
		zstdLevel = chunker.DefaultZstdLevel
	}
	comp, err := chunker.NewCompressor(zstdLevel, crypto.DefaultMaxPlaintextSize)
	if err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	capChk := opts.Capacity
	if capChk == nil {
		capChk = defaultCapacityChecker{db: opts.DB, cfg: opts.Config}
	}

	return &Service{
		db:              opts.DB,
		cfg:             opts.Config,
		blobs:           opts.BlobStore,
		keys:            opts.Keys,
		keyProviderFunc: opts.KeyProviderFunc,
		sandboxes:       opts.Sandboxes,
		images:          opts.Images,
		executor:        opts.Executor,
		ownerLocker:     opts.OwnerLocker,
		capacity:        capChk,
		bus:             opts.Bus,
		runner:          opts.Runner,
		sealer:          sealer,
		compressor:      comp,
		logger:          logger,
		now:             nowFn,
	}, nil
}

// RegisterJobHandlers registers JobKindRebase on runner before runner.Start.
func (s *Service) RegisterJobHandlers(runner *jobs.Runner) {
	if runner == nil {
		return
	}
	s.runner = runner
	runner.Register(JobKindRebase, s.runJob)
}

// Submit validates and queues an asynchronous sandbox.rebase job (dry-run by default unless apply=true).
func (s *Service) Submit(ctx context.Context, sourceSandboxID string, req Request, idempotencyKey string) (jobs.Job, error) {
	if !s.cfg.Experimental.Rebase {
		return jobs.Job{}, fmt.Errorf("%w: set experimental.rebase: true in config to enable", ErrFeatureDisabled)
	}
	if s.runner == nil {
		return jobs.Job{}, fmt.Errorf("%w: job runner not configured", ErrInvalidRequest)
	}
	if err := sandbox.ValidateID(sourceSandboxID); err != nil {
		return jobs.Job{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	norm, err := s.normalizeAndValidate(ctx, sourceSandboxID, req)
	if err != nil {
		return jobs.Job{}, err
	}

	p := rebasePayload{SourceSandboxID: sourceSandboxID, Request: norm}
	payloadBytes, err := json.Marshal(p)
	if err != nil {
		return jobs.Job{}, err
	}
	sum := sha256.Sum256(payloadBytes)
	reqHash := hex.EncodeToString(sum[:])

	keyHash := ""
	if trimmed := strings.TrimSpace(idempotencyKey); trimmed != "" {
		kSum := sha256.Sum256([]byte(trimmed))
		keyHash = hex.EncodeToString(kSum[:])
		var existingJobID, existingHash string
		err := s.db.DB().QueryRowContext(
			ctx,
			`SELECT job_id, req_hash FROM rebase_idempotency WHERE source_sandbox_id = ? AND key_hash = ?`,
			sourceSandboxID, keyHash,
		).Scan(&existingJobID, &existingHash)
		if err == nil {
			if existingHash != reqHash {
				return jobs.Job{}, fmt.Errorf("%w: idempotency key already used with different rebase parameters", ErrConflict)
			}
			if j, jErr := s.runner.Get(ctx, existingJobID); jErr == nil {
				return j, nil
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return jobs.Job{}, err
		}
	}

	src, err := s.sandboxes.Get(ctx, sourceSandboxID)
	if err != nil {
		return jobs.Job{}, mapSandboxErr(err)
	}
	job, err := s.runner.Submit(ctx, jobs.SubmitRequest{
		Kind:      JobKindRebase,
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
			`INSERT INTO rebase_idempotency (source_sandbox_id, key_hash, job_id, req_hash, created_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(source_sandbox_id, key_hash) DO NOTHING`,
			sourceSandboxID, keyHash, job.ID, reqHash, s.now().UnixNano(),
		)
	}
	return job, nil
}

// RebaseSync executes a rebase (dry-run or apply) synchronously and returns its Report.
func (s *Service) RebaseSync(ctx context.Context, sourceSandboxID string, req Request) (Report, error) {
	if !s.cfg.Experimental.Rebase {
		return Report{}, fmt.Errorf("%w: set experimental.rebase: true in config to enable", ErrFeatureDisabled)
	}
	if err := sandbox.ValidateID(sourceSandboxID); err != nil {
		return Report{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	norm, err := s.normalizeAndValidate(ctx, sourceSandboxID, req)
	if err != nil {
		return Report{}, err
	}
	src, err := s.sandboxes.Get(ctx, sourceSandboxID)
	if err != nil {
		return Report{}, mapSandboxErr(err)
	}

	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	jobID := "rebase_" + hex.EncodeToString(rnd[:])
	rep := &syncReporter{
		job: jobs.Job{
			ID:        jobID,
			Kind:      JobKindRebase,
			OwnerID:   src.OwnerID,
			SandboxID: sourceSandboxID,
			Status:    jobs.StatusRunning,
		},
	}
	return s.executeRebase(ctx, rebasePayload{SourceSandboxID: sourceSandboxID, Request: norm}, rep)
}

// Reconcile recovers interrupted non-committed rebase runs after daemon restart or SIGKILL.
func (s *Service) Reconcile(ctx context.Context) error {
	rows, err := s.db.DB().QueryContext(
		ctx,
		`SELECT job_id, target_sandbox_id FROM rebase_runs WHERE status IN (?, ?, ?)`,
		phaseValidating, phaseAllocated, phaseSealing,
	)
	if err != nil {
		return fmt.Errorf("rebase reconcile query: %w", err)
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
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	nowNS := s.now().UnixNano()
	for _, r := range stale {
		if r.targetID != "" {
			if _, gErr := s.sandboxes.Get(ctx, r.targetID); errors.Is(gErr, sandbox.ErrNotFound) {
				s.sandboxes.ReleaseCloneTargetByID(ctx, r.targetID)
			}
		}
		if err := s.db.Tx(ctx, func(tx *sql.Tx) error {
			if _, e := tx.ExecContext(ctx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, r.jobID); e != nil {
				return e
			}
			if _, e := tx.ExecContext(ctx, `DELETE FROM checkpoint_references WHERE ref_kind = ? AND ref_id = ?`, refKindRebase, r.jobID); e != nil {
				return e
			}
			_, e := tx.ExecContext(ctx,
				`UPDATE rebase_runs SET status = ?, error_msg = ?, updated_at = ? WHERE job_id = ?`,
				phaseFailed, "daemon restarted mid-rebase before commit", nowNS, r.jobID,
			)
			return e
		}); err != nil {
			return err
		}
	}

	// Mark any in-progress 'applying' run as rebase_failed so it never appears ready.
	_, err = s.db.DB().ExecContext(
		ctx,
		`UPDATE rebase_runs SET status = ?, error_msg = ?, updated_at = ? WHERE status = ?`,
		StatusRebaseFailed, "daemon restarted while applying rebased packages", nowNS, phaseApplying,
	)
	return err
}

func (s *Service) normalizeAndValidate(ctx context.Context, sourceSandboxID string, req Request) (Request, error) {
	if strings.TrimSpace(req.ToImage) == "" {
		return Request{}, fmt.Errorf("%w: to_image is required", ErrInvalidRequest)
	}
	if req.Apply && req.DryRun != nil && *req.DryRun {
		return Request{}, fmt.Errorf("%w: apply=true conflicts with dry_run=true", ErrInvalidRequest)
	}
	apply := req.Apply || (req.DryRun != nil && !*req.DryRun)
	req.Apply = apply
	dryRun := !apply
	req.DryRun = &dryRun

	validAllow, err := ValidateEtcAllowList(req.EtcAllowList)
	if err != nil {
		return Request{}, err
	}
	req.EtcAllowList = validAllow

	src, err := s.sandboxes.Get(ctx, sourceSandboxID)
	if err != nil {
		return Request{}, mapSandboxErr(err)
	}
	if src.State == sandbox.StateDeleted || src.State == sandbox.StateDeleting || src.State == sandbox.StateCreating {
		return Request{}, fmt.Errorf("%w: source sandbox %s is in state %q", ErrConflict, src.ID, src.State)
	}

	toImg, err := s.images.Inspect(ctx, strings.TrimSpace(req.ToImage))
	if err != nil {
		if errors.Is(err, images.ErrNotFound) {
			return Request{}, fmt.Errorf("%w: target image %q not found", ErrNotFound, req.ToImage)
		}
		if errors.Is(err, images.ErrInvalidRef) {
			return Request{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		return Request{}, err
	}
	req.ToImage = toImg.Manifest.Reference()

	if apply {
		if s.executor == nil {
			return Request{}, fmt.Errorf("%w: sandbox executor is required when apply=true", ErrInvalidRequest)
		}
		req.Name = strings.TrimSpace(req.Name)
		if err := sandbox.ValidateName(req.Name); err != nil {
			return Request{}, fmt.Errorf("%w: target sandbox name: %w", ErrInvalidRequest, err)
		}
		var dup int
		if qErr := s.db.DB().QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM sandboxes WHERE owner_id = ? AND name = ? AND deleted_at IS NULL`,
			src.OwnerID, req.Name,
		).Scan(&dup); qErr != nil {
			return Request{}, qErr
		} else if dup > 0 {
			return Request{}, fmt.Errorf("%w: sandbox named %q already exists for owner", ErrConflict, req.Name)
		}
		lim := src.Limits
		if req.Limits != nil {
			lim = *req.Limits
		}
		if _, err := sandbox.ValidateLimits(lim, s.cfg.Limits.Max); err != nil {
			return Request{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		if s.capacity != nil {
			if err := s.capacity.Check(ctx, s.cfg.Sched, lim); err != nil {
				return Request{}, err
			}
		}
	}
	if req.ForceIPv4 == nil {
		t := true
		req.ForceIPv4 = &t
	}
	return req, nil
}

func (s *Service) runJob(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
	var p rebasePayload
	if err := json.Unmarshal(rep.Job().Payload, &p); err != nil {
		return nil, fmt.Errorf("%w: invalid rebase payload: %w", ErrInvalidRequest, err)
	}
	res, err := s.executeRebase(ctx, p, rep)
	if err != nil {
		return nil, err
	}
	return json.Marshal(res)
}

type srcCheckpoint struct {
	ID                 string
	SandboxID          string
	OwnerID            string
	Seq                uint64
	Scope              manifest.ScopeKind
	ManifestBlobID     string
	ManifestSHA256     string
	ParentManifestHash string
	TreeSummaryHash    string
	BaseImageDigest    string
}

func (s *Service) executeRebase(ctx context.Context, p rebasePayload, rep jobs.Reporter) (Report, error) {
	jobID := rep.Job().ID
	now := s.now()
	src, err := s.sandboxes.Get(ctx, p.SourceSandboxID)
	if err != nil {
		return Report{}, mapSandboxErr(err)
	}
	toDet, err := s.images.Inspect(ctx, p.Request.ToImage)
	if err != nil {
		return Report{}, err
	}

	includeHome := true
	if p.Request.IncludeHome != nil {
		includeHome = *p.Request.IncludeHome
	}

	if _, err := s.db.DB().ExecContext(
		ctx,
		`INSERT INTO rebase_runs (job_id, owner_id, source_sandbox_id, to_image, dry_run, status, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(job_id) DO NOTHING`,
		jobID, src.OwnerID, src.ID, p.Request.ToImage, boolToInt(!p.Request.Apply), phaseValidating, now.UnixNano(), now.UnixNano(),
	); err != nil {
		return Report{}, fmt.Errorf("rebase: record run intent: %w", err)
	}

	var (
		alloc         *sandbox.CloneAllocations
		targetID      string
		committed     bool
		pinnedCleanup = true
	)
	defer func() {
		if !committed {
			cCtx, cCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cCancel()
			if alloc != nil {
				s.sandboxes.ReleaseCloneHostResources(cCtx, alloc)
			}
			_ = s.db.Tx(cCtx, func(tx *sql.Tx) error {
				_, _ = tx.ExecContext(cCtx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, jobID)
				_, _ = tx.ExecContext(cCtx, `DELETE FROM checkpoint_references WHERE ref_kind = ? AND ref_id = ?`, refKindRebase, jobID)
				_, _ = tx.ExecContext(cCtx, `UPDATE rebase_runs SET status = ?, updated_at = ? WHERE job_id = ? AND status IN (?, ?, ?)`,
					phaseFailed, s.now().UnixNano(), jobID, phaseValidating, phaseAllocated, phaseSealing)
				return nil
			})
		} else if pinnedCleanup {
			cCtx, cCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cCancel()
			_, _ = s.db.DB().ExecContext(cCtx, `DELETE FROM checkpoint_references WHERE ref_kind = ? AND ref_id = ?`, refKindRebase, jobID)
		}
	}()

	if s.ownerLocker != nil {
		unlock := s.ownerLocker.RLockOwner(src.OwnerID)
		defer unlock()
	}

	// Resolve source system (+ optional home) checkpoints and pin against retention/GC.
	var (
		sysCkpt  srcCheckpoint
		homeCkpt srcCheckpoint
		hasHome  bool
	)
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		var rErr error
		sysCkpt, rErr = resolveScopedCheckpointTx(ctx, tx, src.ID, src.OwnerID, manifest.ScopeSystem, p.Request.CheckpointID)
		if rErr != nil {
			return rErr
		}
		pinTS := s.now().UnixNano()
		if _, e := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO checkpoint_references (checkpoint_id, ref_kind, ref_id, created_at) VALUES (?, ?, ?, ?)`,
			sysCkpt.ID, refKindRebase, jobID, pinTS,
		); e != nil {
			return e
		}
		if includeHome {
			homeCkpt, rErr = resolveScopedCheckpointTx(ctx, tx, src.ID, src.OwnerID, manifest.ScopeHome, p.Request.CheckpointID)
			if rErr == nil {
				hasHome = true
				if _, e := tx.ExecContext(ctx,
					`INSERT OR IGNORE INTO checkpoint_references (checkpoint_id, ref_kind, ref_id, created_at) VALUES (?, ?, ?, ?)`,
					homeCkpt.ID, refKindRebase, jobID, pinTS,
				); e != nil {
					return e
				}
			} else if !errors.Is(rErr, ErrCheckpointMissing) || p.Request.CheckpointID != "" {
				// If user explicitly requested a checkpoint ID that doesn't match home, only skip if no home checkpoint exists at all.
				var cnt int
				_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM checkpoints WHERE sandbox_id = ? AND scope = 'home' AND status = 'completed'`, src.ID).Scan(&cnt)
				if cnt > 0 {
					homeCkpt, rErr = resolveScopedCheckpointTx(ctx, tx, src.ID, src.OwnerID, manifest.ScopeHome, "")
					if rErr == nil {
						hasHome = true
						_, _ = tx.ExecContext(ctx, `INSERT OR IGNORE INTO checkpoint_references (checkpoint_id, ref_kind, ref_id, created_at) VALUES (?, ?, ?, ?)`,
							homeCkpt.ID, refKindRebase, jobID, pinTS)
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return Report{}, err
	}

	s.emitEvent(ctx, events.EventRebaseStarted, src.OwnerID, src.ID, jobID, map[string]any{
		"source_sandbox_id": src.ID,
		"to_image":          toDet.Manifest.Reference(),
		"dry_run":           !p.Request.Apply,
	})
	_ = rep.Progress(ctx, 15, "verifying checkpoint package manifest and chunks")

	kp, err := s.resolveKeyProvider()
	if err != nil {
		return Report{}, err
	}
	idKey, err := kp.GetOwnerKey(ctx, src.OwnerID, keys.PurposeID, 0)
	if err != nil {
		return Report{}, fmt.Errorf("derive id key: %w", err)
	}
	defer idKey.Zeroize()
	manKey, err := kp.GetOwnerKey(ctx, src.OwnerID, keys.PurposeManifest, 0)
	if err != nil {
		return Report{}, fmt.Errorf("derive manifest key: %w", err)
	}
	defer manKey.Zeroize()

	sysRoot, sysRootSHA, sysSizes, err := s.loadAndVerifyCheckpoint(ctx, src, sysCkpt, manKey, jobID)
	if err != nil {
		return Report{}, err
	}
	var (
		homeRoot    manifest.Root
		homeRootSHA string
		homeSizes   map[string]int64
	)
	if hasHome {
		homeRoot, homeRootSHA, homeSizes, err = s.loadAndVerifyCheckpoint(ctx, src, homeCkpt, manKey, jobID)
		if err != nil {
			return Report{}, err
		}
	}

	// Stream system manifest to enumerate /etc candidates for the rebase plan.
	var srcEtcPaths []string
	err = manifest.ReadEntries(ctx, sysRoot, s.sealer, manKey, func(fCtx context.Context, chunkID string) ([]byte, error) {
		return readBlobBounded(fCtx, s.blobs, src.OwnerID, chunkID, manifest.MaxManifestChunkPlaintext+4096)
	}, func(e manifest.Entry) error {
		if e.Kind == manifest.KindWhiteout {
			return nil
		}
		rel := string(e.Path)
		if strings.HasPrefix(rel, "etc/") && len(srcEtcPaths) < MaxEtcReportedPaths*4 {
			srcEtcPaths = append(srcEtcPaths, rel)
		}
		return nil
	})
	if err != nil {
		return Report{}, fmt.Errorf("%w: scan source system manifest: %w", ErrCheckpointMissing, err)
	}

	plan, err := ComputePlan(sysRoot.PackageManifest, toDet, srcEtcPaths, p.Request.EtcAllowList)
	if err != nil {
		return Report{}, err
	}

	if !p.Request.Apply {
		repObj := Report{
			Experimental:       true,
			Status:             StatusDryRun,
			Applied:            false,
			SourceSandboxID:    src.ID,
			SourceCheckpointID: sysCkpt.ID,
			Plan:               plan,
			CompletedAt:        s.now(),
		}
		if hasHome {
			repObj.HomeCheckpointID = homeCkpt.ID
		}
		repJSON, _ := json.Marshal(repObj)
		_ = s.db.Tx(ctx, func(tx *sql.Tx) error {
			_, _ = tx.ExecContext(ctx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, jobID)
			_, _ = tx.ExecContext(ctx, `DELETE FROM checkpoint_references WHERE ref_kind = ? AND ref_id = ?`, refKindRebase, jobID)
			_, err := tx.ExecContext(ctx, `UPDATE rebase_runs SET status = 'dry_run_ok', report_json = ?, updated_at = ? WHERE job_id = ?`,
				string(repJSON), s.now().UnixNano(), jobID)
			return err
		})
		committed = true
		pinnedCleanup = false
		_ = rep.Progress(ctx, 100, "dry-run rebase plan complete")
		s.emitEvent(ctx, events.EventRebaseCompleted, src.OwnerID, src.ID, jobID, map[string]any{
			"status":     StatusDryRun,
			"to_install": len(plan.ToInstall),
		})
		return repObj, nil
	}

	// APPLY MODE: create a new sandbox onto toDet image without mutating src.
	if len(plan.Conflicts) > 0 {
		return Report{}, fmt.Errorf("%w: rebase plan has unresolved conflicts: %s", ErrConflict, strings.Join(plan.Conflicts, "; "))
	}

	targetID, err = s.sandboxes.AllocateCloneTargetID()
	if err != nil {
		return Report{}, err
	}
	if _, err := s.db.DB().ExecContext(
		ctx,
		`UPDATE rebase_runs SET target_sandbox_id = ?, status = ?, updated_at = ? WHERE job_id = ?`,
		targetID, phaseAllocated, s.now().UnixNano(), jobID,
	); err != nil {
		return Report{}, err
	}
	alloc, err = s.sandboxes.AllocateCloneHostResources(ctx, targetID)
	if err != nil {
		return Report{}, err
	}

	if _, err := s.db.DB().ExecContext(ctx, `UPDATE rebase_runs SET status = ?, updated_at = ? WHERE job_id = ?`, phaseSealing, s.now().UnixNano(), jobID); err != nil {
		return Report{}, err
	}
	_ = rep.Progress(ctx, 35, "re-sealing filtered upper and home checkpoints onto target image")

	sysPrepared, err := s.resealScope(ctx, jobID, src.OwnerID, targetID, sysCkpt, sysRoot, sysRootSHA, sysSizes, &toDet, p.Request.EtcAllowList, idKey, manKey)
	if err != nil {
		return Report{}, err
	}
	prepared := []preparedScope{sysPrepared}
	if hasHome {
		homePrep, hErr := s.resealScope(ctx, jobID, src.OwnerID, targetID, homeCkpt, homeRoot, homeRootSHA, homeSizes, nil, nil, idKey, manKey)
		if hErr != nil {
			return Report{}, hErr
		}
		prepared = append(prepared, homePrep)
	}

	lim := src.Limits
	if p.Request.Limits != nil {
		lim = *p.Request.Limits
	}
	var hooks sandbox.Hooks
	if p.Request.Hooks != nil {
		hooks = *p.Request.Hooks
	}
	lastCkpt := prepared[len(prepared)-1].newCkptID
	newSB := &sandbox.Sandbox{
		ID:               targetID,
		OwnerID:          src.OwnerID,
		Name:             p.Request.Name,
		Username:         src.Username,
		UID:              src.UID,
		Image:            toDet.Manifest.Reference(),
		Toolchains:       append([]string(nil), src.Toolchains...),
		Limits:           lim,
		IdlePolicy:       src.IdlePolicy,
		CheckpointPolicy: src.CheckpointPolicy,
		Env:              copyMap(src.Env),
		Hooks:            hooks,
		State:            sandbox.StateCold,
		KeepAlive:        src.KeepAlive,
		LastCheckpointID: lastCkpt,
	}

	if err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		commitNS := s.now().UnixNano()
		if err := s.sandboxes.InsertColdCloneTx(ctx, tx, newSB, alloc); err != nil {
			return err
		}
		for _, pr := range prepared {
			metaRaw, _ := json.Marshal(map[string]any{"rebased_from": pr.root.ClonedFrom})
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO checkpoints (
					id, sandbox_id, owner_id, seq, scope, kind, label, pinned, expires_at,
					manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
					base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json,
					created_at, completed_at
				) VALUES (?, ?, ?, 1, ?, 'manual', '', 0, NULL, ?, ?, '', ?, ?, ?, ?, ?, 'completed', ?, ?, ?)`,
				pr.newCkptID, newSB.ID, newSB.OwnerID, string(pr.scope),
				pr.rootBlobID, pr.rootSHA256, pr.root.TreeSummaryHash,
				pr.root.BaseImageDigest, int64(pr.root.EntryCount), int64(pr.root.TotalDataBytes), //nolint:gosec // bounded
				sumSizes(pr.referenced), string(metaRaw), commitNS, commitNS,
			); err != nil {
				return err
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
				if _, err := refStmt.ExecContext(ctx, newSB.OwnerID, cid, pr.newCkptID, sz, commitNS); err != nil {
					_ = refStmt.Close()
					_ = chunkStmt.Close()
					return err
				}
				if _, err := chunkStmt.ExecContext(ctx, newSB.OwnerID, cid, sz, commitNS, commitNS); err != nil {
					_ = refStmt.Close()
					_ = chunkStmt.Close()
					return err
				}
			}
			_ = refStmt.Close()
			_ = chunkStmt.Close()
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO owner_gc_state (owner_id, generation, updated_at)
			VALUES (?, 1, ?)
			ON CONFLICT(owner_id) DO UPDATE SET generation = generation + 1, updated_at = excluded.updated_at`,
			newSB.OwnerID, commitNS,
		); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, jobID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM checkpoint_references WHERE ref_kind = ? AND ref_id = ?`, refKindRebase, jobID); err != nil {
			return err
		}
		details, _ := json.Marshal(map[string]any{
			"source_sandbox_id": src.ID,
			"to_image":          newSB.Image,
			"to_install":        plan.ToInstall,
		})
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
			VALUES ('stratad', ?, ?, 'sandbox.rebase', ?, 'allowed', ?, ?)`,
			newSB.OwnerID, newSB.ID, "sandbox/"+newSB.ID, string(details), commitNS,
		); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE rebase_runs SET status = ?, updated_at = ? WHERE job_id = ?`, phaseApplying, commitNS, jobID)
		return err
	}); err != nil {
		return Report{}, err
	}

	committed = true
	pinnedCleanup = false
	if err := s.sandboxes.FinalizeColdCloneLayout(newSB); err != nil {
		s.logger.Warn("rebase layout finalize warning", slog.String("sandbox_id", newSB.ID), slog.String("error", err.Error()))
	}

	// Hydrate, start, replay apt packages, run post-checks, invalidate file index, and stop cleanly.
	_ = rep.Progress(ctx, 60, "hydrating and starting rebased sandbox")
	s.emitEvent(ctx, events.EventRebaseProgress, src.OwnerID, newSB.ID, jobID, map[string]any{"progress_pct": 60, "phase": "starting"})

	report := Report{
		Experimental:       true,
		Applied:            true,
		SourceSandboxID:    src.ID,
		SourceCheckpointID: sysCkpt.ID,
		HomeCheckpointID:   homeCkpt.ID,
		TargetSandboxID:    newSB.ID,
		Plan:               plan,
	}

	if _, err := s.executor.Start(ctx, newSB.ID); err != nil {
		return s.failAppliedRebase(ctx, jobID, newSB, report, "start", err.Error())
	}

	forceIPv4 := p.Request.ForceIPv4 == nil || *p.Request.ForceIPv4

	// Detect held packages via apt-mark showhold before install.
	holdOut, holdErr := s.executor.Exec(ctx, newSB.ID, ExecArgs{
		User:     "0:0",
		Args:     []string{"/usr/bin/apt-mark", "showhold"},
		TimeoutS: 30,
	})
	report.Steps = append(report.Steps, StepResult{
		Step:      "apt_showhold",
		ExitCode:  holdOut.ExitCode,
		Output:    holdOut.Output,
		Truncated: holdOut.Truncated,
		Error:     errString(holdErr),
	})
	if holdErr == nil && holdOut.ExitCode == 0 {
		for _, line := range strings.Split(holdOut.Output, "\n") {
			if pkg := strings.TrimSpace(line); pkg != "" && manifest.ValidateDebianPackageName(pkg) {
				report.HeldPackages = append(report.HeldPackages, pkg)
			}
		}
		if len(report.HeldPackages) > 0 {
			report.Warnings = append(report.Warnings, fmt.Sprintf("held packages detected: %s", strings.Join(report.HeldPackages, ", ")))
		}
	}

	if len(plan.ToInstall) > 0 {
		_ = rep.Progress(ctx, 75, fmt.Sprintf("installing %d manual package(s)", len(plan.ToInstall)))
		s.emitEvent(ctx, events.EventRebaseProgress, src.OwnerID, newSB.ID, jobID, map[string]any{"progress_pct": 75, "phase": "apt_install"})

		updateArgs := []string{"/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", "/usr/bin/apt-get"}
		if forceIPv4 {
			updateArgs = append(updateArgs, "-o", "Acquire::ForceIPv4=true")
		}
		updateArgs = append(updateArgs, "-o", "Acquire::Retries=3", "update")

		updOut, updErr := s.executor.Exec(ctx, newSB.ID, ExecArgs{
			User:     "0:0",
			Args:     updateArgs,
			Env:      []string{"DEBIAN_FRONTEND=noninteractive"},
			TimeoutS: 180,
		})
		report.Steps = append(report.Steps, StepResult{
			Step:      "apt_update",
			ExitCode:  updOut.ExitCode,
			Output:    updOut.Output,
			Truncated: updOut.Truncated,
			Error:     errString(updErr),
		})
		if updErr != nil || updOut.ExitCode != 0 {
			_, _ = s.executor.Stop(context.WithoutCancel(ctx), newSB.ID)
			return s.failAppliedRebase(ctx, jobID, newSB, report, "apt_update", fmt.Sprintf("apt-get update failed (exit=%d): %v", updOut.ExitCode, updErr))
		}

		installArgs := []string{"/usr/bin/env", "DEBIAN_FRONTEND=noninteractive", "/usr/bin/apt-get"}
		if forceIPv4 {
			installArgs = append(installArgs, "-o", "Acquire::ForceIPv4=true")
		}
		installArgs = append(installArgs, "-o", "Acquire::Retries=3", "-y", "--no-install-recommends", "install", "--")
		for _, pkg := range plan.ToInstall {
			if !manifest.ValidateDebianPackageName(pkg) {
				_, _ = s.executor.Stop(context.WithoutCancel(ctx), newSB.ID)
				return s.failAppliedRebase(ctx, jobID, newSB, report, "apt_install", fmt.Sprintf("invalid package name %q", pkg))
			}
			installArgs = append(installArgs, pkg)
		}

		instOut, instErr := s.executor.Exec(ctx, newSB.ID, ExecArgs{
			User:     "0:0",
			Args:     installArgs,
			Env:      []string{"DEBIAN_FRONTEND=noninteractive"},
			TimeoutS: 300,
		})
		report.Steps = append(report.Steps, StepResult{
			Step:      "apt_install",
			ExitCode:  instOut.ExitCode,
			Output:    instOut.Output,
			Truncated: instOut.Truncated,
			Error:     errString(instErr),
		})
		if instErr != nil || instOut.ExitCode != 0 {
			_, _ = s.executor.Stop(context.WithoutCancel(ctx), newSB.ID)
			return s.failAppliedRebase(ctx, jobID, newSB, report, "apt_install", fmt.Sprintf("apt-get install failed (exit=%d): %v", instOut.ExitCode, instErr))
		}
	}

	_ = rep.Progress(ctx, 90, "running dpkg --audit and apt-get check")
	auditOut, auditErr := s.executor.Exec(ctx, newSB.ID, ExecArgs{
		User:     "0:0",
		Args:     []string{"/usr/bin/dpkg", "--audit"},
		TimeoutS: 60,
	})
	auditClean := auditErr == nil && auditOut.ExitCode == 0 && strings.TrimSpace(auditOut.Output) == ""
	report.DpkgAuditClean = auditClean
	report.Steps = append(report.Steps, StepResult{
		Step:      "dpkg_audit",
		ExitCode:  auditOut.ExitCode,
		Output:    auditOut.Output,
		Truncated: auditOut.Truncated,
		Error:     errString(auditErr),
	})

	chkOut, chkErr := s.executor.Exec(ctx, newSB.ID, ExecArgs{
		User:     "0:0",
		Args:     []string{"/usr/bin/apt-get", "check"},
		TimeoutS: 60,
	})
	aptOK := chkErr == nil && chkOut.ExitCode == 0
	report.AptCheckPassed = aptOK
	report.Steps = append(report.Steps, StepResult{
		Step:      "apt_check",
		ExitCode:  chkOut.ExitCode,
		Output:    chkOut.Output,
		Truncated: chkOut.Truncated,
		Error:     errString(chkErr),
	})

	_, _ = s.executor.Stop(context.WithoutCancel(ctx), newSB.ID)

	// Atomically invalidate snapshot_file_index for newSB because apt replay mutated upper/.
	_ = s.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM snapshot_file_index WHERE sandbox_id = ?`, newSB.ID)
		return err
	})

	if !auditClean || !aptOK {
		return s.failAppliedRebase(ctx, jobID, newSB, report, "post_checks", fmt.Sprintf("post-check failed (dpkg_audit_clean=%t apt_check_passed=%t)", auditClean, aptOK))
	}

	if err := s.sandboxes.SetRebaseStatus(ctx, newSB.ID, StatusReady); err != nil {
		return Report{}, err
	}
	latestSB, err := s.sandboxes.Get(ctx, newSB.ID)
	if err == nil {
		report.TargetSandbox = latestSB
	} else {
		newSB.RebaseStatus = StatusReady
		report.TargetSandbox = newSB
	}
	report.Status = StatusReady
	report.CompletedAt = s.now()

	repRaw, _ := json.Marshal(report)
	_, _ = s.db.DB().ExecContext(
		ctx,
		`UPDATE rebase_runs SET status = ?, report_json = ?, updated_at = ? WHERE job_id = ?`,
		StatusReady, string(repRaw), s.now().UnixNano(), jobID,
	)

	_ = rep.Progress(ctx, 100, "rebased sandbox ready")
	s.emitEvent(ctx, events.EventRebaseCompleted, src.OwnerID, newSB.ID, jobID, map[string]any{
		"source_sandbox_id": src.ID,
		"target_sandbox_id": newSB.ID,
		"status":            StatusReady,
		"to_image":          newSB.Image,
	})
	return report, nil
}

func (s *Service) failAppliedRebase(ctx context.Context, jobID string, newSB *sandbox.Sandbox, rep Report, step, msg string) (Report, error) {
	cCtx := context.WithoutCancel(ctx)
	_ = s.db.Tx(cCtx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(cCtx, `DELETE FROM snapshot_file_index WHERE sandbox_id = ?`, newSB.ID)
		return err
	})
	_ = s.sandboxes.SetRebaseStatus(cCtx, newSB.ID, StatusRebaseFailed)
	if latest, gErr := s.sandboxes.Get(cCtx, newSB.ID); gErr == nil {
		rep.TargetSandbox = latest
	} else {
		newSB.RebaseStatus = StatusRebaseFailed
		rep.TargetSandbox = newSB
	}
	rep.Status = StatusRebaseFailed
	rep.Errors = append(rep.Errors, fmt.Sprintf("%s: %s", step, msg))
	rep.CompletedAt = s.now()

	raw, _ := json.Marshal(rep)
	_, _ = s.db.DB().ExecContext(
		cCtx,
		`UPDATE rebase_runs SET status = ?, report_json = ?, error_msg = ?, updated_at = ? WHERE job_id = ?`,
		StatusRebaseFailed, string(raw), msg, s.now().UnixNano(), jobID,
	)
	s.emitEvent(cCtx, events.EventRebaseFailed, newSB.OwnerID, newSB.ID, jobID, map[string]any{
		"status": StatusRebaseFailed,
		"step":   step,
		"error":  msg,
	})
	return rep, nil
}

type preparedScope struct {
	scope      manifest.ScopeKind
	newCkptID  string
	root       manifest.Root
	sealedRoot []byte
	rootBlobID string
	rootSHA256 string
	referenced map[string]int64
}

func (s *Service) loadAndVerifyCheckpoint(
	ctx context.Context,
	src *sandbox.Sandbox,
	ckpt srcCheckpoint,
	manKey keys.DerivedKey,
	jobID string,
) (manifest.Root, string, map[string]int64, error) {
	if ckpt.OwnerID != src.OwnerID {
		return manifest.Root{}, "", nil, fmt.Errorf("%w: checkpoint owner %q != sandbox owner %q", ErrCrossOwner, ckpt.OwnerID, src.OwnerID)
	}
	sealedRoot, err := readBlobBounded(ctx, s.blobs, src.OwnerID, ckpt.ManifestBlobID, manifest.MaxRootBlobPlaintext+4096)
	if err != nil {
		if errors.Is(err, blobstore.ErrNotFound) {
			return manifest.Root{}, "", nil, fmt.Errorf("%w: manifest root %s missing", ErrCheckpointMissing, ckpt.ManifestBlobID)
		}
		return manifest.Root{}, "", nil, fmt.Errorf("%w: fetch manifest root %s: %w", ErrCheckpointMissing, ckpt.ManifestBlobID, err)
	}
	root, actualSHA, err := manifest.OpenRoot(s.sealer, manKey, src.OwnerID, src.ID, ckpt.Scope, ckpt.ManifestBlobID, ckpt.ManifestSHA256, sealedRoot)
	if err != nil {
		return manifest.Root{}, "", nil, fmt.Errorf("%w: verify manifest %s: %w", ErrCheckpointMissing, ckpt.ID, err)
	}
	if root.Seq != ckpt.Seq || root.ParentManifestHash != ckpt.ParentManifestHash {
		return manifest.Root{}, "", nil, fmt.Errorf("%w: manifest chain mismatch on %s", ErrCheckpointMissing, ckpt.ID)
	}

	sizes, err := s.loadCheckpointChunkSizes(ctx, src.OwnerID, ckpt.ID)
	if err != nil {
		return manifest.Root{}, "", nil, err
	}
	toCheck := make([]string, 0, len(sizes)+len(root.Chunks)+1)
	seen := make(map[string]struct{}, len(sizes)+len(root.Chunks)+1)
	for cid := range sizes {
		seen[cid] = struct{}{}
		toCheck = append(toCheck, cid)
	}
	for _, mc := range root.Chunks {
		if _, ok := seen[mc.ChunkID]; !ok {
			seen[mc.ChunkID] = struct{}{}
			toCheck = append(toCheck, mc.ChunkID)
		}
	}
	if err := s.verifyChunksExist(ctx, src.OwnerID, toCheck); err != nil {
		return manifest.Root{}, "", nil, err
	}
	if err := s.pinInflightChunks(ctx, jobID, src.OwnerID, sizes); err != nil {
		return manifest.Root{}, "", nil, err
	}
	return root, actualSHA, sizes, nil
}

func (s *Service) resealScope(
	ctx context.Context,
	jobID, ownerID, targetID string,
	srcCkpt srcCheckpoint,
	srcRoot manifest.Root,
	srcRootSHA string,
	chunkSizes map[string]int64,
	toDet *images.Details,
	allowEtc []string,
	idKey, manKey keys.DerivedKey,
) (preparedScope, error) {
	newCkptID, err := newCheckpointID()
	if err != nil {
		return preparedScope{}, err
	}
	baseDigest := srcRoot.BaseImageDigest
	layersList := append([]string(nil), srcRoot.Layers...)
	if toDet != nil {
		baseDigest = toDet.Manifest.BaseDigest
		layersList = append([]string(nil), toDet.Manifest.Layers...)
	}

	referenced := make(map[string]int64)
	mw, err := manifest.NewWriter(manifest.WriterConfig{
		SandboxID:       targetID,
		OwnerID:         ownerID,
		Kind:            srcCkpt.Scope,
		Seq:             1,
		CreatedAt:       s.now(),
		BaseImageDigest: baseDigest,
		Layers:          layersList,
		ClonedFrom: &manifest.CloneProvenance{
			SourceSandboxID:      srcCkpt.SandboxID,
			SourceCheckpointID:   srcCkpt.ID,
			SourceSeq:            srcCkpt.Seq,
			SourceManifestSHA256: srcRootSHA,
		},
		Sealer:      s.sealer,
		Compressor:  s.compressor,
		ManifestKey: manKey,
		IDKey:       idKey,
		EmitChunk: func(eCtx context.Context, cid string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
			return s.uploadManifestChunkPinned(eCtx, jobID, ownerID, cid, sealed, referenced)
		},
	})
	if err != nil {
		return preparedScope{}, err
	}

	excludedFiles := make(map[string]struct{})
	err = manifest.ReadEntries(ctx, srcRoot, s.sealer, manKey, func(fCtx context.Context, cid string) ([]byte, error) {
		return readBlobBounded(fCtx, s.blobs, ownerID, cid, manifest.MaxManifestChunkPlaintext+4096)
	}, func(e manifest.Entry) error {
		if toDet != nil && srcCkpt.Scope == manifest.ScopeSystem {
			rel := string(e.Path)
			if excl, _ := ShouldExcludeSystemEntry(rel, e.Kind == manifest.KindDir, allowEtc); excl {
				if e.Kind == manifest.KindFile {
					excludedFiles[rel] = struct{}{}
				}
				return nil
			}
			if e.Kind == manifest.KindHardlink {
				if _, droppedTarget := excludedFiles[string(e.LinkTarget)]; droppedTarget {
					return nil
				}
			}
		}
		if e.Kind == manifest.KindFile {
			for _, ext := range e.Extents {
				for _, cr := range ext.Chunks {
					if sz, ok := chunkSizes[cr.ChunkID]; ok {
						referenced[cr.ChunkID] = sz
					} else {
						referenced[cr.ChunkID] = int64(cr.PlaintextLen)
					}
				}
			}
		}
		return mw.WriteEntry(ctx, e)
	})
	if err != nil {
		return preparedScope{}, err
	}

	root, sealedRoot, rootID, rootSHA, err := mw.Finalize(ctx)
	if err != nil {
		return preparedScope{}, err
	}
	if err := s.uploadManifestChunkPinned(ctx, jobID, ownerID, rootID, sealedRoot, referenced); err != nil {
		return preparedScope{}, err
	}
	return preparedScope{
		scope:      srcCkpt.Scope,
		newCkptID:  newCkptID,
		root:       root,
		sealedRoot: sealedRoot,
		rootBlobID: rootID,
		rootSHA256: rootSHA,
		referenced: referenced,
	}, nil
}

func (s *Service) uploadManifestChunkPinned(ctx context.Context, jobID, ownerID, cid string, sealed []byte, referenced map[string]int64) error {
	nowNS := s.now().UnixNano()
	sz := int64(len(sealed))
	referenced[cid] = sz
	if err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO inflight_run_chunks (job_id, owner_id, chunk_id, size_bytes, created_at) VALUES (?, ?, ?, ?, ?)`,
			jobID, ownerID, cid, sz, nowNS,
		); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO chunks (owner_id, chunk_id, size_bytes, first_seen_at, last_seen_at, first_unreferenced_at)
			VALUES (?, ?, ?, ?, ?, NULL)
			ON CONFLICT(owner_id, chunk_id) DO UPDATE SET last_seen_at = excluded.last_seen_at, first_unreferenced_at = NULL`,
			ownerID, cid, sz, nowNS, nowNS,
		)
		return err
	}); err != nil {
		return err
	}
	return s.blobs.Put(ctx, ownerID, cid, bytes.NewReader(sealed), sz)
}

func resolveScopedCheckpointTx(ctx context.Context, tx *sql.Tx, sbID, ownerID string, scope manifest.ScopeKind, cid string) (srcCheckpoint, error) {
	var row *sql.Row
	if strings.TrimSpace(cid) != "" {
		row = tx.QueryRowContext(ctx, `
			SELECT id, sandbox_id, owner_id, seq, scope, manifest_blob_id, manifest_sha256,
			       parent_manifest_hash, tree_summary_hash, base_image_digest
			FROM checkpoints WHERE sandbox_id = ? AND owner_id = ? AND id = ? AND scope = ? AND status = 'completed'`,
			sbID, ownerID, cid, string(scope),
		)
	} else {
		row = tx.QueryRowContext(ctx, `
			SELECT id, sandbox_id, owner_id, seq, scope, manifest_blob_id, manifest_sha256,
			       parent_manifest_hash, tree_summary_hash, base_image_digest
			FROM checkpoints WHERE sandbox_id = ? AND owner_id = ? AND scope = ? AND status = 'completed'
			ORDER BY completed_at DESC, seq DESC LIMIT 1`,
			sbID, ownerID, string(scope),
		)
	}
	var out srcCheckpoint
	var scopeStr string
	var seqI int64
	err := row.Scan(
		&out.ID, &out.SandboxID, &out.OwnerID, &seqI, &scopeStr,
		&out.ManifestBlobID, &out.ManifestSHA256, &out.ParentManifestHash,
		&out.TreeSummaryHash, &out.BaseImageDigest,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return srcCheckpoint{}, fmt.Errorf("%w: no completed %s checkpoint for sandbox %s", ErrCheckpointMissing, scope, sbID)
	}
	if err != nil {
		return srcCheckpoint{}, err
	}
	if seqI <= 0 {
		return srcCheckpoint{}, fmt.Errorf("%w: invalid checkpoint seq %d", ErrCheckpointMissing, seqI)
	}
	out.Seq = uint64(seqI)
	out.Scope = manifest.ScopeKind(scopeStr)
	return out, nil
}

func (s *Service) loadCheckpointChunkSizes(ctx context.Context, ownerID, ckptID string) (map[string]int64, error) {
	rows, err := s.db.DB().QueryContext(ctx, `SELECT chunk_id, size_bytes FROM chunk_refs WHERE owner_id = ? AND checkpoint_id = ?`, ownerID, ckptID)
	if err != nil {
		return nil, err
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

func (s *Service) verifyChunksExist(ctx context.Context, ownerID string, ids []string) error {
	for i := 0; i < len(ids); i += checkBatchSize {
		end := min(i+checkBatchSize, len(ids))
		missing, err := s.blobs.Check(ctx, ownerID, ids[i:end])
		if err != nil {
			return fmt.Errorf("%w: verify chunks in store: %w", ErrCheckpointMissing, err)
		}
		if len(missing) > 0 {
			return fmt.Errorf("%w: referenced chunk %s missing from store (%d missing)", ErrCheckpointMissing, missing[0], len(missing))
		}
	}
	return nil
}

func (s *Service) pinInflightChunks(ctx context.Context, jobID, ownerID string, sizes map[string]int64) error {
	if len(sizes) == 0 {
		return nil
	}
	nowNS := s.now().UnixNano()
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO inflight_run_chunks (job_id, owner_id, chunk_id, size_bytes, created_at) VALUES (?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer func() { _ = stmt.Close() }()
		for cid, sz := range sizes {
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
	kp, err := s.keyProviderFunc()
	if err != nil {
		return nil, err
	}
	s.keys = kp
	return kp, nil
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

type syncReporter struct{ job jobs.Job }

func (r *syncReporter) Job() jobs.Job { return r.job }
func (r *syncReporter) Progress(_ context.Context, pct int, msg string) error {
	r.job.ProgressPct = pct
	r.job.ProgressMsg = msg
	return nil
}

func readBlobBounded(ctx context.Context, store blobstore.BlobStore, ownerID, id string, limit int64) ([]byte, error) {
	rc, err := store.Get(ctx, ownerID, id)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	raw, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("blob %s exceeds %d byte limit", id, limit)
	}
	return raw, nil
}

func newCheckpointID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ckpt_" + hex.EncodeToString(b[:]), nil
}

func mapSandboxErr(err error) error {
	if errors.Is(err, sandbox.ErrNotFound) {
		return fmt.Errorf("%w: %w", ErrNotFound, err)
	}
	return err
}

func copyMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sumSizes(m map[string]int64) int64 {
	var total int64
	for _, v := range m {
		total += v
	}
	return total
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
