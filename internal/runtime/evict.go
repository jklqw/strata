package runtime

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/snapshot"
)

// CheckpointManager handles synchronous checkpointing and restorability checks for eviction.
type CheckpointManager interface {
	CreateSync(ctx context.Context, sandboxID string, req checkpoint.CreateRequest) (checkpoint.CreateResult, error)
	List(ctx context.Context, sandboxID, scope string) ([]checkpoint.Checkpoint, error)
	VerifyRestorable(ctx context.Context, sandboxID, checkpointID string) error
}

// RestoreManager handles synchronous cold-to-warm hydration through the verified restore pipeline.
type RestoreManager interface {
	HydrateCheckpoint(ctx context.Context, sandboxID, checkpointID string) (restore.Result, error)
	Reconcile(ctx context.Context) error
}

// PostStopHook executes caller-configured post_stop synchronization before eviction.
type PostStopHook interface {
	PostStop(ctx context.Context, sb *sandbox.Sandbox) error
}

// TreeContentVerifier validates trashed files against indexed extents when stat anchors differ.
type TreeContentVerifier interface {
	VerifyFileExtents(ctx context.Context, ownerID string, f *os.File, fileSize int64, expected []manifest.Extent) (bool, error)
}

type noopPostStopHook struct{}

func (noopPostStopHook) PostStop(context.Context, *sandbox.Sandbox) error { return nil }

// EvictOptions configures POST /v1/sandboxes/{id}:evict.
type EvictOptions struct {
	// TakeCheckpoint controls whether Evict automatically creates a fresh consistent checkpoint
	// when existing system/home checkpoints are missing or stale (default true when nil).
	TakeCheckpoint *bool `json:"take_checkpoint,omitempty"`
}

const (
	evictPhasePrepare    = "prepare"
	evictPhaseTrashed    = "trashed"
	evictPhaseCold       = "cold"
	evictPhaseRolledBack = "rolled_back"
	evictPhasePurged     = "purged_trash"
)

// Lock order across lifecycle, checkpoints, restores, and GC (deadlock-free DAG):
//
// Global controller locks are NEVER held across sandbox operations or network I/O;
// Reconcile uses per-sandbox TryLock acquisition (`tryLockSandbox` / `tryLockIdleSandbox`)
// and skips any sandbox currently performing a lifecycle, hook, or BlobStore operation.
// Per-sandbox locks (`Controller.lockSandbox`) and `FSWriterLocks` are NEVER held across
// network I/O (hooks or BlobStore calls) or SQLite transactions.
//
// Lock acquisition DAG:
//  1. Controller.lockSandbox(sandboxID) (local lifecycle transitions, mount/cgroup/runtime ops)
//  2. gc.OwnerLocks (RLockOwner for checkpoint/restore/clone/diff; LockOwner for GC)
//  3. checkpoint.Service.lockSandbox / restore.Service.lockSandbox
//  4. sandbox.FSWriterLocks (RLockFSWriter for Home writers; LockFSWriter for evict/restore/hydrate/purge)
//  5. store.Store SQLite Tx

// Evict transitions a stopped(warm) sandbox to cold after ensuring fresh durable checkpoints
// for both system and home, re-verifying every chunk in BlobStore, moving local upper/work/home
// into a same-FS trash directory for evict_trash_minutes, and preserving spec/subid/quota/IPAM.
func (c *Controller) Evict(ctx context.Context, sandboxID string, opts EvictOptions) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	sbLocked := true
	netOpActive := false
	defer func() {
		if netOpActive {
			c.setNetOpActive(sandboxID, false)
		}
		if sbLocked {
			unlock()
		}
	}()

	if c.isNetOpActive(sandboxID) {
		return nil, fmt.Errorf("%w: concurrent checkpoint/hydrate operation in progress on sandbox %s", sandbox.ErrConflict, sandboxID)
	}
	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State != sandbox.StateStopped {
		return nil, fmt.Errorf("%w: sandbox %s must be stopped before eviction (current state %s)", sandbox.ErrConflict, sb.ID, sb.State)
	}
	if err := c.ensureNoActiveSandboxJobs(ctx, sb.ID); err != nil {
		return nil, err
	}
	if err := c.checkPostStopForEvict(ctx, sb); err != nil {
		return nil, err
	}
	if c.checkpoints == nil {
		return nil, fmt.Errorf("%w: checkpoint service unavailable for eviction", sandbox.ErrConflict)
	}

	sbDir, err := c.sandboxes.SandboxDir(sb.ID)
	if err != nil {
		return nil, err
	}

	takeCkpt := true
	if opts.TakeCheckpoint != nil {
		takeCkpt = *opts.TakeCheckpoint
	}

	sysCkpt, homeCkpt, currentErr := c.resolveCurrentEvictCheckpoints(ctx, sb, sbDir)
	needCreate := currentErr != nil
	if needCreate && !takeCkpt {
		return nil, fmt.Errorf("%w: %w", sandbox.ErrConflict, currentErr)
	}

	// Mark an active lock-free network operation on sandboxID, then release lockSandbox so
	// slow BlobStore CreateSync/VerifyRestorable network I/O NEVER blocks Reconcile or other sandboxes.
	c.setNetOpActive(sb.ID, true)
	netOpActive = true
	unlock()
	sbLocked = false

	if needCreate {
		if _, cErr := c.checkpoints.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{
			Scope: checkpoint.ScopeBoth,
			Mode:  snapshot.ModeConsistent,
			Kind:  checkpoint.KindAuto,
		}); cErr != nil {
			return nil, fmt.Errorf("evict final checkpoint failed: %w", cErr)
		}
		sysCkpt, homeCkpt, err = c.findLatestScopeCheckpoints(ctx, sb.ID)
		if err != nil {
			return nil, fmt.Errorf("%w: post-checkpoint lookup failed: %w", sandbox.ErrConflict, err)
		}
	}

	// Verify every manifest and data chunk of BOTH checkpoints in BlobStore without holding locks.
	if err := c.checkpoints.VerifyRestorable(ctx, sb.ID, sysCkpt.ID); err != nil {
		return nil, fmt.Errorf("%w: system checkpoint verification failed: %w", sandbox.ErrConflict, err)
	}
	if err := c.checkpoints.VerifyRestorable(ctx, sb.ID, homeCkpt.ID); err != nil {
		return nil, fmt.Errorf("%w: home checkpoint verification failed: %w", sandbox.ErrConflict, err)
	}
	verifiedSysID, verifiedHomeID := sysCkpt.ID, homeCkpt.ID

	// Re-acquire per-sandbox lock and exclusive filesystem writer lock for the local atomic transition.
	unlock = c.lockSandbox(sandboxID)
	sbLocked = true
	c.setNetOpActive(sandboxID, false)
	netOpActive = false

	return c.evictFinishLocked(ctx, sandboxID, sbDir, verifiedSysID, verifiedHomeID)
}

func (c *Controller) checkPostStopForEvict(ctx context.Context, sb *sandbox.Sandbox) error {
	if c.hooks != nil && strings.TrimSpace(sb.Hooks.PostStop) != "" {
		if err := c.hooks.EnsurePostStopReadyForEvict(ctx, sb); err != nil {
			return fmt.Errorf("%w: %w", sandbox.ErrConflict, err)
		}
	}
	hook := c.postStopHook
	if hook == nil {
		hook = noopPostStopHook{}
	}
	if err := hook.PostStop(ctx, sb); err != nil {
		return fmt.Errorf("%w: post_stop hook failed: %w", sandbox.ErrConflict, err)
	}
	return nil
}

func (c *Controller) evictFinishLocked(ctx context.Context, sandboxID, sbDir, verifiedSysID, verifiedHomeID string) (*sandbox.Sandbox, error) {
	// Exclusive host-side filesystem writer lock: prevents Home API writes from landing between
	// the final freshness check and CAS to cold.
	unlockFS := c.lockFSExclusive(sandboxID)
	defer func() {
		if unlockFS != nil {
			unlockFS()
		}
	}()

	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State != sandbox.StateStopped {
		return nil, fmt.Errorf("%w: sandbox %s changed state to %s before eviction", sandbox.ErrConflict, sb.ID, sb.State)
	}
	if err := c.ensureNoActiveSandboxJobs(ctx, sb.ID); err != nil {
		return nil, err
	}
	if err := c.checkPostStopForEvict(ctx, sb); err != nil {
		return nil, err
	}

	sysCkpt, homeCkpt, currentErr := c.resolveCurrentEvictCheckpoints(ctx, sb, sbDir)
	if currentErr != nil {
		c.emitEvictionAborted(ctx, sb, verifiedSysID, verifiedHomeID, currentErr.Error())
		return nil, fmt.Errorf("%w: final freshness check failed: %w", sandbox.ErrConflict, currentErr)
	}
	if sysCkpt.ID != verifiedSysID || homeCkpt.ID != verifiedHomeID {
		reason := "checkpoint set changed concurrently before eviction; retry"
		c.emitEvictionAborted(ctx, sb, sysCkpt.ID, homeCkpt.ID, reason)
		return nil, fmt.Errorf("%w: %s", sandbox.ErrConflict, reason)
	}

	if _, err := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateStopped, sandbox.StateEvicting); err != nil {
		return nil, err
	}
	if err := c.fault("evict.after_cas_evicting", sb.ID); err != nil {
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
		return nil, err
	}

	runID := newEvictID()
	trashRel := ".evict-trash-" + runID
	now := c.nowFn().UTC()
	nowNs := now.UnixNano()
	trashExpires := now.Add(time.Duration(max(0, c.evictTrashMinutes)) * time.Minute).UnixNano()

	if _, err := c.db.DB().ExecContext(
		ctx,
		`INSERT INTO eviction_runs (
			id, sandbox_id, owner_id, phase, system_ckpt_id, home_ckpt_id, trash_rel, trash_expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		runID, sb.ID, sb.OwnerID, evictPhasePrepare, sysCkpt.ID, homeCkpt.ID, trashRel, trashExpires, nowNs, nowNs,
	); err != nil {
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
		return nil, fmt.Errorf("evict: record eviction_run: %w", err)
	}
	if err := c.fault("evict.after_record", sb.ID); err != nil {
		_, _ = c.db.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE eviction_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE id = ?`,
			evictPhaseRolledBack, err.Error(), time.Now().UTC().UnixNano(), runID)
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
		return nil, err
	}

	if err := moveDirsToTrashRooted(sbDir, trashRel, []string{"upper", "work", "home"}); err != nil {
		_, _ = c.db.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE eviction_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE id = ?`,
			evictPhaseRolledBack, err.Error(), time.Now().UTC().UnixNano(), runID)
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
		return nil, fmt.Errorf("evict: move local directories to trash: %w", err)
	}
	if err := c.fault("evict.after_trash_before_verify", sb.ID); err != nil {
		_ = restoreDirsFromTrashRooted(sbDir, trashRel, []string{"upper", "work", "home"})
		_, _ = c.db.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE eviction_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE id = ?`,
			evictPhaseRolledBack, err.Error(), time.Now().UTC().UnixNano(), runID)
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
		c.emitEvictionAborted(ctx, sb, sysCkpt.ID, homeCkpt.ID, err.Error())
		return nil, err
	}

	// Post-trash verification pass (F1 defense-in-depth): verify trashed trees still match
	// the checkpoint file index anchors (and content hashes where anchors differ) before CAS cold.
	if reason, vErr := c.verifyTrashedTreesAgainstCheckpoint(ctx, sb, sbDir, trashRel, sysCkpt, homeCkpt); vErr != nil || reason != "" {
		if reason == "" && vErr != nil {
			reason = vErr.Error()
		}
		if rErr := restoreDirsFromTrashRooted(sbDir, trashRel, []string{"upper", "work", "home"}); rErr != nil {
			return nil, fmt.Errorf("evict: post-trash verification failed (%s) and trash rollback failed: %w", reason, rErr)
		}
		_, _ = c.db.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE eviction_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE id = ?`,
			evictPhaseRolledBack, reason, time.Now().UTC().UnixNano(), runID)
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
		c.emitEvictionAborted(ctx, sb, sysCkpt.ID, homeCkpt.ID, reason)
		if vErr != nil {
			return nil, fmt.Errorf("%w: post-trash verification failed: %w", sandbox.ErrConflict, vErr)
		}
		return nil, fmt.Errorf("%w: eviction aborted after trash verification mismatch: %s", sandbox.ErrConflict, reason)
	}

	_, _ = c.db.DB().ExecContext(
		ctx,
		`UPDATE eviction_runs SET phase = ?, updated_at = ? WHERE id = ?`,
		evictPhaseTrashed, c.nowFn().UTC().UnixNano(), runID,
	)
	if err := c.fault("evict.after_trash", sb.ID); err != nil {
		// Leave trashed state in place so either crash Reconcile completes to cold or RollbackEviction restores instantly.
		return nil, err
	}

	coldSB, err := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateEvicting, sandbox.StateCold)
	if err != nil {
		_ = restoreDirsFromTrashRooted(sbDir, trashRel, []string{"upper", "work", "home"})
		_, _ = c.db.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE eviction_runs SET phase = ?, error_msg = ?, updated_at = ? WHERE id = ?`,
			evictPhaseRolledBack, err.Error(), time.Now().UTC().UnixNano(), runID)
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
		c.emitEvictionAborted(ctx, sb, sysCkpt.ID, homeCkpt.ID, err.Error())
		return nil, err
	}
	_, _ = c.db.DB().ExecContext(
		ctx,
		`UPDATE eviction_runs SET phase = ?, updated_at = ? WHERE id = ?`,
		evictPhaseCold, c.nowFn().UTC().UnixNano(), runID,
	)
	if unlockFS != nil {
		unlockFS()
		unlockFS = nil
	}

	if c.bus != nil {
		payload, _ := json.Marshal(map[string]any{
			"system_checkpoint_id": sysCkpt.ID,
			"home_checkpoint_id":   homeCkpt.ID,
			"trash_expires_at":     time.Unix(0, trashExpires).UTC(),
		})
		_, _ = c.bus.Publish(ctx, events.Event{
			Type:      events.EventSandboxEvicted,
			OwnerID:   sb.OwnerID,
			SandboxID: sb.ID,
			Payload:   payload,
		})
	}

	if c.evictTrashMinutes == 0 {
		_ = c.purgeEvictTrashRun(ctx, runID, sb.ID, sbDir, trashRel)
	}
	return coldSB, nil
}

// RollbackEviction restores local upper/work/home from an unexpired eviction trash directory
// back into stopped(warm) state without needing to download from BlobStore.
func (c *Controller) RollbackEviction(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	defer unlock()
	if c.isNetOpActive(sandboxID) {
		return nil, fmt.Errorf("%w: concurrent checkpoint/hydrate operation in progress on sandbox %s", sandbox.ErrConflict, sandboxID)
	}
	unlockFS := c.lockFSExclusive(sandboxID)
	defer unlockFS()

	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State != sandbox.StateCold && sb.State != sandbox.StateEvicting {
		return nil, fmt.Errorf("%w: sandbox %s is in state %q (not cold or evicting)", sandbox.ErrConflict, sb.ID, sb.State)
	}

	var runID, phase, trashRel string
	var expiresAtNs int64
	err = c.db.DB().QueryRowContext(
		ctx,
		`SELECT id, phase, trash_rel, trash_expires_at
		 FROM eviction_runs
		 WHERE sandbox_id = ? AND phase IN (?, ?)
		 ORDER BY created_at DESC LIMIT 1`,
		sb.ID, evictPhaseTrashed, evictPhaseCold,
	).Scan(&runID, &phase, &trashRel, &expiresAtNs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("%w: no active eviction trash rollback window for sandbox %s", sandbox.ErrConflict, sb.ID)
	}
	if err != nil {
		return nil, err
	}
	nowNs := c.nowFn().UTC().UnixNano()
	if nowNs > expiresAtNs {
		return nil, fmt.Errorf("%w: eviction trash rollback window expired for sandbox %s", sandbox.ErrConflict, sb.ID)
	}

	sbDir, err := c.sandboxes.SandboxDir(sb.ID)
	if err != nil {
		return nil, err
	}
	if err := restoreDirsFromTrashRooted(sbDir, trashRel, []string{"upper", "work", "home"}); err != nil {
		return nil, err
	}
	_, _ = c.db.DB().ExecContext(
		ctx,
		`UPDATE eviction_runs SET phase = ?, updated_at = ? WHERE id = ?`,
		evictPhaseRolledBack, nowNs, runID,
	)

	// Transition cold -> hydrating -> stopped or evicting -> stopped cleanly.
	if sb.State == sandbox.StateEvicting {
		return c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
	}
	if _, err := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateCold, sandbox.StateHydrating); err != nil {
		return nil, err
	}
	return c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateHydrating, sandbox.StateStopped)
}

// Hydrate transitions a cold sandbox back to stopped(warm) by restoring its latest
// verified system and home checkpoints. On any failure, the sandbox stays cold with zero partial data.
func (c *Controller) Hydrate(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	unlock := c.lockSandbox(sandboxID)
	sbLocked := true
	defer func() {
		if sbLocked {
			unlock()
		}
	}()
	if c.isNetOpActive(sandboxID) {
		return nil, fmt.Errorf("%w: concurrent checkpoint/hydrate operation in progress on sandbox %s", sandbox.ErrConflict, sandboxID)
	}

	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State != sandbox.StateCold {
		return nil, fmt.Errorf("%w: sandbox %s must be cold to hydrate (current state %s)", sandbox.ErrConflict, sb.ID, sb.State)
	}
	return c.hydrateLocked(ctx, sandboxID, &unlock, &sbLocked)
}

func (c *Controller) hydrateLocked(ctx context.Context, sandboxID string, unlock *func(), sbLocked *bool) (*sandbox.Sandbox, error) {
	sb, err := c.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State != sandbox.StateCold {
		return nil, fmt.Errorf("%w: sandbox %s is in state %q (expected cold)", sandbox.ErrConflict, sb.ID, sb.State)
	}
	if err := c.ensureNoActiveSandboxJobs(ctx, sb.ID); err != nil {
		return nil, err
	}
	if c.checkpoints == nil || c.restorer == nil {
		return nil, fmt.Errorf("%w: checkpoint/restore service unavailable for hydration", sandbox.ErrConflict)
	}

	var (
		hasSys  bool
		hasHome bool
	)
	var sysCkpt, homeCkpt checkpoint.Checkpoint
	sysCkpt, homeCkpt, hasSys, hasHome, err = c.findHydratableScopeCheckpoints(ctx, sb.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", sandbox.ErrConflict, err)
	}

	sbDir, err := c.sandboxes.SandboxDir(sb.ID)
	if err != nil {
		return nil, err
	}

	if _, err := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateCold, sandbox.StateHydrating); err != nil {
		return nil, err
	}

	// Prepare empty local mount targets under exclusive host FS writer lock, then release before
	// HydrateCheckpoint network downloads (Hydrating state blocks all Home writers with 409).
	unlockPrepFS := c.lockFSExclusive(sb.ID)
	c.cleanupSandboxTrashOnHydrate(ctx, sb.ID, sbDir)
	prepErr := ensureSubdirsRooted(sbDir, []string{"upper", "work", "home"}, sb.UsernsUIDBase, sb.UID)
	unlockPrepFS()

	// Release per-sandbox lock during BlobStore downloads so unrelated ops and Reconcile never stall.
	c.setNetOpActive(sb.ID, true)
	netOpActive := true
	defer func() {
		if netOpActive {
			c.setNetOpActive(sb.ID, false)
		}
	}()
	if *sbLocked {
		(*unlock)()
		*sbLocked = false
	}

	reacquireAndRevert := func(cause error) (*sandbox.Sandbox, error) {
		if !*sbLocked {
			*unlock = c.lockSandbox(sb.ID)
			*sbLocked = true
		}
		if netOpActive {
			c.setNetOpActive(sb.ID, false)
			netOpActive = false
		}
		unlockFailFS := c.lockFSExclusive(sb.ID)
		_ = removeSubdirRooted(sbDir, "upper")
		_ = removeSubdirRooted(sbDir, "work")
		_ = removeSubdirRooted(sbDir, "home")
		_, _ = c.sandboxes.TransitionState(context.WithoutCancel(ctx), sb.ID, sandbox.StateHydrating, sandbox.StateCold)
		unlockFailFS()
		return nil, cause
	}

	if prepErr != nil {
		return reacquireAndRevert(fmt.Errorf("hydrate prepare local dirs: %w", prepErr))
	}

	if hasSys {
		c.emitHydrateProgress(ctx, sb, 5, "hydrating system diff")
		if err := c.fault("hydrate.before_system", sb.ID); err != nil {
			return reacquireAndRevert(err)
		}
		if _, err := c.restorer.HydrateCheckpoint(ctx, sb.ID, sysCkpt.ID); err != nil {
			return reacquireAndRevert(fmt.Errorf("hydrate system checkpoint %s: %w", sysCkpt.ID, err))
		}
	}

	if hasHome {
		c.emitHydrateProgress(ctx, sb, 55, "hydrating home directory")
		if err := c.fault("hydrate.after_system", sb.ID); err != nil {
			return reacquireAndRevert(err)
		}
		if _, err := c.restorer.HydrateCheckpoint(ctx, sb.ID, homeCkpt.ID); err != nil {
			return reacquireAndRevert(fmt.Errorf("hydrate home checkpoint %s: %w", homeCkpt.ID, err))
		}
	}

	if err := c.fault("hydrate.after_home", sb.ID); err != nil {
		return reacquireAndRevert(err)
	}

	if !*sbLocked {
		*unlock = c.lockSandbox(sb.ID)
		*sbLocked = true
	}
	c.setNetOpActive(sb.ID, false)
	netOpActive = false

	unlockFinFS := c.lockFSExclusive(sb.ID)
	if err := ensureSubdirsRooted(sbDir, []string{"etc", "logs", "rootfs", "work"}, sb.UsernsUIDBase, sb.UID); err != nil {
		unlockFinFS()
		return reacquireAndRevert(fmt.Errorf("hydrate recreate sandbox dirs: %w", err))
	}

	warmSB, err := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateHydrating, sandbox.StateStopped)
	c.markFSWrite(sb.ID)
	unlockFinFS()
	if err != nil {
		return reacquireAndRevert(err)
	}
	c.emitHydrateProgress(ctx, warmSB, 100, "hydrated")

	if c.bus != nil {
		payload, _ := json.Marshal(map[string]any{
			"system_checkpoint_id": sysCkpt.ID,
			"home_checkpoint_id":   homeCkpt.ID,
		})
		_, _ = c.bus.Publish(ctx, events.Event{
			Type:      events.EventSandboxHydrated,
			OwnerID:   warmSB.OwnerID,
			SandboxID: warmSB.ID,
			Payload:   payload,
		})
	}
	return warmSB, nil
}

// SweepExpiredEvictTrash permanently removes expired same-FS trash directories for cold sandboxes.
func (c *Controller) SweepExpiredEvictTrash(ctx context.Context) error {
	return c.sweepExpiredEvictTrash(ctx)
}

func (c *Controller) sweepExpiredEvictTrash(ctx context.Context) error {
	nowNs := c.nowFn().UTC().UnixNano()
	rows, err := c.db.DB().QueryContext(
		ctx,
		`SELECT e.id, e.sandbox_id, e.trash_rel
		 FROM eviction_runs e
		 JOIN sandboxes s ON s.id = e.sandbox_id
		 WHERE e.phase = ? AND e.trash_expires_at <= ? AND s.state = ?`,
		evictPhaseCold, nowNs, string(sandbox.StateCold),
	)
	if err != nil {
		return err
	}
	type item struct{ id, sandboxID, trashRel string }
	var due []item
	for rows.Next() {
		var it item
		if sErr := rows.Scan(&it.id, &it.sandboxID, &it.trashRel); sErr != nil {
			_ = rows.Close()
			return sErr
		}
		due = append(due, it)
	}
	if rErr := rows.Err(); rErr != nil {
		_ = rows.Close()
		return rErr
	}
	_ = rows.Close()

	var firstErr error
	for _, it := range due {
		unlock, ok := c.tryLockSandbox(it.sandboxID)
		if !ok {
			continue
		}
		if c.isNetOpActive(it.sandboxID) {
			unlock()
			continue
		}
		sb, gErr := c.sandboxes.Get(ctx, it.sandboxID)
		if gErr == nil && sb.State == sandbox.StateCold {
			sbDir, dErr := c.sandboxes.SandboxDir(it.sandboxID)
			if dErr == nil {
				if pErr := c.purgeEvictTrashRun(ctx, it.id, it.sandboxID, sbDir, it.trashRel); pErr != nil && firstErr == nil {
					firstErr = pErr
				}
			}
		}
		unlock()
	}
	return firstErr
}

func (c *Controller) purgeEvictTrashRun(ctx context.Context, runID, sandboxID, sbDir, trashRel string) error {
	if trashRel != "" {
		if err := removeSubdirRooted(sbDir, trashRel); err != nil {
			return err
		}
	}
	_, err := c.db.DB().ExecContext(
		ctx,
		`UPDATE eviction_runs SET phase = ?, updated_at = ? WHERE id = ? AND sandbox_id = ?`,
		evictPhasePurged, c.nowFn().UTC().UnixNano(), runID, sandboxID,
	)
	return err
}

func (c *Controller) cleanupSandboxTrashOnHydrate(ctx context.Context, sandboxID, sbDir string) {
	rows, err := c.db.DB().QueryContext(
		ctx,
		`SELECT id, trash_rel FROM eviction_runs WHERE sandbox_id = ? AND phase IN (?, ?)`,
		sandboxID, evictPhaseCold, evictPhaseTrashed,
	)
	if err != nil {
		return
	}
	type item struct{ id, trashRel string }
	var items []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.trashRel) == nil {
			items = append(items, it)
		}
	}
	_ = rows.Close()
	for _, it := range items {
		_ = c.purgeEvictTrashRun(ctx, it.id, sandboxID, sbDir, it.trashRel)
	}
}

func (c *Controller) reconcileEvictingLocked(ctx context.Context, sb *sandbox.Sandbox, sbDir string) error {
	c.cleanupSandboxResources(ctx, sb.ID, sbDir)
	unlockFS := c.lockFSExclusive(sb.ID)
	defer unlockFS()

	var runID, phase, sysCkptID, homeCkptID, trashRel string
	err := c.db.DB().QueryRowContext(
		ctx,
		`SELECT id, phase, system_ckpt_id, home_ckpt_id, trash_rel
		 FROM eviction_runs WHERE sandbox_id = ? ORDER BY created_at DESC LIMIT 1`,
		sb.ID,
	).Scan(&runID, &phase, &sysCkptID, &homeCkptID, &trashRel)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if err == nil && phase == evictPhaseTrashed && c.checkpointsExistCompleted(ctx, sb.ID, sysCkptID, homeCkptID) {
		if _, tErr := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateEvicting, sandbox.StateCold); tErr != nil {
			return tErr
		}
		_, _ = c.db.DB().ExecContext(
			ctx,
			`UPDATE eviction_runs SET phase = ?, updated_at = ? WHERE id = ?`,
			evictPhaseCold, c.nowFn().UTC().UnixNano(), runID,
		)
		return nil
	}

	// Interrupted pre-trash or missing durable checkpoint: roll back cleanly to stopped(warm).
	if trashRel != "" {
		if rErr := restoreDirsFromTrashRooted(sbDir, trashRel, []string{"upper", "work", "home"}); rErr != nil {
			return fmt.Errorf("reconcile evicting rollback trash %s: %w", sb.ID, rErr)
		}
	}
	if runID != "" {
		_, _ = c.db.DB().ExecContext(
			ctx,
			`UPDATE eviction_runs SET phase = ?, updated_at = ? WHERE id = ?`,
			evictPhaseRolledBack, c.nowFn().UTC().UnixNano(), runID,
		)
	}
	_, tErr := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateEvicting, sandbox.StateStopped)
	return tErr
}

func (c *Controller) reconcileHydratingLocked(ctx context.Context, sb *sandbox.Sandbox, sbDir string) error {
	c.cleanupSandboxResources(ctx, sb.ID, sbDir)
	if c.restorer != nil {
		_ = c.restorer.Reconcile(ctx)
	}
	// Interrupted hydrate must NEVER leave partial local data or boot warm. Revert cleanly to cold.
	unlockFS := c.lockFSExclusive(sb.ID)
	defer unlockFS()
	_ = removeSubdirRooted(sbDir, "upper")
	_ = removeSubdirRooted(sbDir, "work")
	_ = removeSubdirRooted(sbDir, "home")
	_, err := c.sandboxes.TransitionState(ctx, sb.ID, sandbox.StateHydrating, sandbox.StateCold)
	return err
}

func (c *Controller) checkpointsExistCompleted(ctx context.Context, sandboxID, sysID, homeID string) bool {
	if sysID == "" || homeID == "" {
		return false
	}
	var cnt int
	err := c.db.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM checkpoints WHERE sandbox_id = ? AND id IN (?, ?) AND status = 'completed'`,
		sandboxID, sysID, homeID,
	).Scan(&cnt)
	return err == nil && cnt == 2
}

func (c *Controller) ensureNoActiveSandboxJobs(ctx context.Context, sandboxID string) error {
	var cnt int
	if err := c.db.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM jobs
		 WHERE sandbox_id = ? AND status IN ('queued', 'running')
		   AND kind IN ('checkpoint.create', 'checkpoint.restore', 'sandbox.evict', 'sandbox.hydrate', 'sandbox.clone')`,
		sandboxID,
	).Scan(&cnt); err != nil {
		return err
	}
	if cnt > 0 {
		return fmt.Errorf("%w: active checkpoint/restore/evict/hydrate job running for sandbox %s", sandbox.ErrConflict, sandboxID)
	}
	if err := c.db.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM checkpoint_runs WHERE sandbox_id = ? AND phase NOT IN ('completed', 'failed')`,
		sandboxID,
	).Scan(&cnt); err != nil {
		return err
	}
	if cnt > 0 {
		return fmt.Errorf("%w: in-flight checkpoint run exists for sandbox %s", sandbox.ErrConflict, sandboxID)
	}
	if err := c.db.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM restore_runs WHERE sandbox_id = ? AND phase NOT IN ('completed', 'failed')`,
		sandboxID,
	).Scan(&cnt); err != nil {
		return err
	}
	if cnt > 0 {
		return fmt.Errorf("%w: in-flight restore run exists for sandbox %s", sandbox.ErrConflict, sandboxID)
	}
	return nil
}

func (c *Controller) findLatestScopeCheckpoints(ctx context.Context, sandboxID string) (sysCkpt, homeCkpt checkpoint.Checkpoint, err error) {
	sysCkpt, homeCkpt, hasSys, hasHome, err := c.findHydratableScopeCheckpoints(ctx, sandboxID)
	if err != nil {
		return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, err
	}
	if !hasSys || !hasHome {
		return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, fmt.Errorf("no checkpoint covering both system and home scopes")
	}
	return sysCkpt, homeCkpt, nil
}

func (c *Controller) findHydratableScopeCheckpoints(ctx context.Context, sandboxID string) (sysCkpt, homeCkpt checkpoint.Checkpoint, hasSys, hasHome bool, err error) {
	all, err := c.checkpoints.List(ctx, sandboxID, "")
	if err != nil {
		return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, false, false, err
	}
	for _, cp := range all {
		if cp.Status != "completed" {
			continue
		}
		switch cp.Scope {
		case manifest.ScopeSystem:
			if !hasSys || cp.Seq > sysCkpt.Seq {
				sysCkpt = cp
				hasSys = true
			}
		case manifest.ScopeHome:
			if !hasHome || cp.Seq > homeCkpt.Seq {
				homeCkpt = cp
				hasHome = true
			}
		}
	}
	if !hasSys && !hasHome {
		return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, false, false, fmt.Errorf("no completed checkpoint found for hydration")
	}
	return sysCkpt, homeCkpt, hasSys, hasHome, nil
}

func (c *Controller) resolveCurrentEvictCheckpoints(ctx context.Context, sb *sandbox.Sandbox, sbDir string) (sysCkpt, homeCkpt checkpoint.Checkpoint, err error) {
	sysCkpt, homeCkpt, err = c.findLatestScopeCheckpoints(ctx, sb.ID)
	if err != nil {
		return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, err
	}
	if c.fileIndex == nil {
		return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, fmt.Errorf("checkpoint stale: snapshot file index unavailable")
	}

	for _, pair := range []struct {
		scope manifest.ScopeKind
		cp    checkpoint.Checkpoint
	}{
		{manifest.ScopeSystem, sysCkpt},
		{manifest.ScopeHome, homeCkpt},
	} {
		idxRows, iErr := c.fileIndex.LoadAll(ctx, sb.ID, pair.scope)
		if iErr != nil {
			return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, iErr
		}
		ok, reason, cErr := isScopeTreeCurrentRooted(ctx, sbDir, pair.scope, pair.cp.CreatedAt.UnixNano(), idxRows)
		if cErr != nil {
			return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, cErr
		}
		if !ok {
			return checkpoint.Checkpoint{}, checkpoint.Checkpoint{}, fmt.Errorf("checkpoint stale (%s): %s", pair.scope, reason)
		}
	}
	return sysCkpt, homeCkpt, nil
}

func (c *Controller) emitHydrateProgress(ctx context.Context, sb *sandbox.Sandbox, pct int, msg string) {
	if c.bus == nil || sb == nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"operation":    "hydrate",
		"progress_pct": pct,
		"message":      msg,
	})
	_, _ = c.bus.Publish(ctx, events.Event{
		Type:      events.EventHydrateProgress,
		OwnerID:   sb.OwnerID,
		SandboxID: sb.ID,
		Payload:   payload,
	})
}

func (c *Controller) verifyTrashedTreesAgainstCheckpoint(
	ctx context.Context,
	sb *sandbox.Sandbox,
	sbDir, trashRel string,
	sysCkpt, homeCkpt checkpoint.Checkpoint,
) (string, error) {
	if c.fileIndex == nil {
		return "snapshot file index unavailable for post-trash verification", nil
	}
	var contentVerifier TreeContentVerifier
	if v, ok := c.checkpoints.(TreeContentVerifier); ok {
		contentVerifier = v
	}

	for _, pair := range []struct {
		scope manifest.ScopeKind
		cp    checkpoint.Checkpoint
	}{
		{manifest.ScopeSystem, sysCkpt},
		{manifest.ScopeHome, homeCkpt},
	} {
		idxRows, iErr := c.fileIndex.LoadAll(ctx, sb.ID, pair.scope)
		if iErr != nil {
			return "", iErr
		}
		var verifyFn fileExtentsVerifierFn
		if contentVerifier != nil {
			verifyFn = func(fCtx context.Context, f *os.File, fileSize int64, expected []manifest.Extent) (bool, error) {
				return contentVerifier.VerifyFileExtents(fCtx, sb.OwnerID, f, fileSize, expected)
			}
		}
		ok, reason, vErr := verifyScopeTreeInTrashRooted(ctx, sbDir, trashRel, pair.scope, pair.cp.CreatedAt.UnixNano(), idxRows, verifyFn)
		if vErr != nil {
			return "", vErr
		}
		if !ok {
			return fmt.Sprintf("%s mismatch in trash: %s", pair.scope, reason), nil
		}
	}
	return "", nil
}

func (c *Controller) emitEvictionAborted(ctx context.Context, sb *sandbox.Sandbox, sysID, homeID, reason string) {
	if c.bus == nil || sb == nil {
		return
	}
	payload, _ := json.Marshal(map[string]any{
		"system_checkpoint_id": sysID,
		"home_checkpoint_id":   homeID,
		"reason":               reason,
	})
	_, _ = c.bus.Publish(context.WithoutCancel(ctx), events.Event{
		Type:      events.EventSandboxEvictionAborted,
		OwnerID:   sb.OwnerID,
		SandboxID: sb.ID,
		Payload:   payload,
	})
}

func (c *Controller) lockFSExclusive(sandboxID string) func() {
	if c.sandboxes == nil {
		return func() {}
	}
	return c.sandboxes.LockFSWriter(sandboxID)
}

func (c *Controller) markFSWrite(sandboxID string) {
	if c.sandboxes != nil {
		c.sandboxes.MarkFSWrite(sandboxID)
	}
}

func (c *Controller) nowFn() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func newEvictID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

var _ = slog.Default
