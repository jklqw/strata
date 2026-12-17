package checkpoint

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
)

const minRetainedPerScope = 2

// ComputeRetentionPlan partitions completed checkpoints for one sandbox into keep and prune slices
// according to policy, safety floors (newest 2 per scope, newest overall, manual/labeled/pinned),
// active job protections, and external clone/dependency references.
func ComputeRetentionPlan(
	checkpoints []Checkpoint,
	policy sandbox.CheckpointPolicy,
	referencedIDs map[string]bool,
	activeJobCkptIDs map[string]bool,
) (keep []Checkpoint, prune []Checkpoint) {
	byScope := make(map[manifest.ScopeKind][]Checkpoint)
	for _, cp := range checkpoints {
		if cp.Status != "completed" {
			continue
		}
		byScope[cp.Scope] = append(byScope[cp.Scope], cp)
	}

	scopes := make([]manifest.ScopeKind, 0, len(byScope))
	for sc := range byScope {
		scopes = append(scopes, sc)
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i] < scopes[j] })

	for _, sc := range scopes {
		list := byScope[sc]
		sort.Slice(list, func(i, j int) bool {
			if list[i].Seq != list[j].Seq {
				return list[i].Seq > list[j].Seq
			}
			if !list[i].CreatedAt.Equal(list[j].CreatedAt) {
				return list[i].CreatedAt.After(list[j].CreatedAt)
			}
			return list[i].ID > list[j].ID
		})

		keepSet := make(map[string]bool, len(list))
		var autos []Checkpoint
		for i, cp := range list {
			// Safety floor: always retain at least the newest 2 completed checkpoints per (sandbox, scope).
			if i < minRetainedPerScope {
				keepSet[cp.ID] = true
			}
			// Manual, labeled, pinned, referenced (e.g. clones), or active-job checkpoints are never auto-pruned.
			if cp.Kind != KindAuto || cp.Pinned || cp.Label != "" || referencedIDs[cp.ID] || activeJobCkptIDs[cp.ID] {
				keepSet[cp.ID] = true
			}
			if cp.Kind == KindAuto {
				autos = append(autos, cp)
			}
		}

		// Apply keep_last_auto over auto checkpoints (newest first).
		if policy.KeepLastAuto > 0 {
			limit := min(policy.KeepLastAuto, len(autos))
			for i := range limit {
				keepSet[autos[i].ID] = true
			}
		}

		// Apply optional daily retention over newest auto checkpoint per UTC day.
		if policy.KeepDaily > 0 {
			seenDays := make(map[string]bool)
			daysKept := 0
			for _, cp := range autos {
				day := cp.CreatedAt.UTC().Format("2006-01-02")
				if seenDays[day] {
					continue
				}
				seenDays[day] = true
				if daysKept < policy.KeepDaily {
					keepSet[cp.ID] = true
					daysKept++
				}
			}
		}

		// Apply optional weekly retention over newest auto checkpoint per ISO week.
		if policy.KeepWeekly > 0 {
			seenWeeks := make(map[string]bool)
			weeksKept := 0
			for _, cp := range autos {
				yr, wk := cp.CreatedAt.UTC().ISOWeek()
				wkKey := fmt.Sprintf("%04d-W%02d", yr, wk)
				if seenWeeks[wkKey] {
					continue
				}
				seenWeeks[wkKey] = true
				if weeksKept < policy.KeepWeekly {
					keepSet[cp.ID] = true
					weeksKept++
				}
			}
		}

		var scopePrune []Checkpoint
		for _, cp := range list {
			if keepSet[cp.ID] {
				keep = append(keep, cp)
			} else {
				scopePrune = append(scopePrune, cp)
			}
		}
		// Return pruned items oldest-first for deterministic cleanup ordering.
		for i := len(scopePrune) - 1; i >= 0; i-- {
			prune = append(prune, scopePrune[i])
		}
	}
	return keep, prune
}

// Reconcile completes any half-done checkpoint deletions left in status='deleting' after a crash.
func (s *Service) Reconcile(ctx context.Context) error {
	rows, err := s.db.DB().QueryContext(
		ctx,
		`SELECT id, sandbox_id, owner_id, seq, scope, kind, label, pinned, expires_at,
		        manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
		        base_image_digest, entry_count, bytes_raw, bytes_stored, status, created_at, completed_at
		 FROM checkpoints WHERE status = 'deleting'`,
	)
	if err != nil {
		return fmt.Errorf("checkpoint: reconcile query deleting rows: %w", err)
	}
	var pending []Checkpoint
	for rows.Next() {
		cp, sErr := scanCheckpointRow(rows)
		if sErr != nil {
			_ = rows.Close()
			return sErr
		}
		pending = append(pending, cp)
	}
	if rErr := rows.Err(); rErr != nil {
		_ = rows.Close()
		return rErr
	}
	_ = rows.Close()

	var firstErr error
	for _, cp := range pending {
		unlock := s.lockSandbox(cp.SandboxID)
		err := s.db.Tx(ctx, func(tx *sql.Tx) error {
			return s.finishDeletingCheckpointTx(ctx, tx, cp, "reconcile", "stratad", false, time.Now().UTC().UnixNano())
		})
		unlock()
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	// Mark any interrupted synchronous checkpoint runs (from eviction) failed and clear their inflight claims.
	nowNs := time.Now().UTC().UnixNano()
	if _, uErr := s.db.DB().ExecContext(
		ctx,
		`UPDATE checkpoint_runs SET phase = ?, error_msg = ?, updated_at = ?
		 WHERE job_id LIKE 'sync_%' AND phase NOT IN (?, ?)`,
		PhaseFailed, "interrupted synchronous checkpoint on daemon restart", nowNs, PhaseCompleted, PhaseFailed,
	); uErr != nil && firstErr == nil {
		firstErr = uErr
	}
	if _, dErr := s.db.DB().ExecContext(
		ctx,
		`DELETE FROM inflight_run_chunks WHERE job_id LIKE 'sync_%'`,
	); dErr != nil && firstErr == nil {
		firstErr = dErr
	}
	return firstErr
}

// SetPinned pins or unpins a completed checkpoint so retention never prunes it.
func (s *Service) SetPinned(ctx context.Context, sandboxID, checkpointID string, pinned bool) (Checkpoint, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if strings.TrimSpace(checkpointID) == "" {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint id required", ErrInvalidRequest)
	}
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return Checkpoint{}, fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return Checkpoint{}, err
	}

	unlockOwner := s.rlockOwner(sb.OwnerID)
	defer unlockOwner()
	unlock := s.lockSandbox(sandboxID)
	defer unlock()

	pinVal := 0
	if pinned {
		pinVal = 1
	}
	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		var status string
		qErr := tx.QueryRowContext(ctx, `SELECT status FROM checkpoints WHERE sandbox_id = ? AND id = ?`, sandboxID, checkpointID).Scan(&status)
		if errors.Is(qErr, sql.ErrNoRows) {
			return fmt.Errorf("%w: checkpoint %s", ErrNotFound, checkpointID)
		}
		if qErr != nil {
			return qErr
		}
		if status != "completed" {
			return fmt.Errorf("%w: checkpoint %s is in status %q", ErrConflict, checkpointID, status)
		}
		_, uErr := tx.ExecContext(ctx, `UPDATE checkpoints SET pinned = ? WHERE sandbox_id = ? AND id = ?`, pinVal, sandboxID, checkpointID)
		return uErr
	})
	if err != nil {
		return Checkpoint{}, err
	}
	return s.Get(ctx, sandboxID, checkpointID)
}

// SetLabel updates or clears the user label on a completed checkpoint.
func (s *Service) SetLabel(ctx context.Context, sandboxID, checkpointID, rawLabel string) (Checkpoint, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if strings.TrimSpace(checkpointID) == "" {
		return Checkpoint{}, fmt.Errorf("%w: checkpoint id required", ErrInvalidRequest)
	}
	label, err := ValidateLabel(rawLabel)
	if err != nil {
		return Checkpoint{}, err
	}
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return Checkpoint{}, fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return Checkpoint{}, err
	}

	unlockOwner := s.rlockOwner(sb.OwnerID)
	defer unlockOwner()
	unlock := s.lockSandbox(sandboxID)
	defer unlock()

	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		var status string
		qErr := tx.QueryRowContext(ctx, `SELECT status FROM checkpoints WHERE sandbox_id = ? AND id = ?`, sandboxID, checkpointID).Scan(&status)
		if errors.Is(qErr, sql.ErrNoRows) {
			return fmt.Errorf("%w: checkpoint %s", ErrNotFound, checkpointID)
		}
		if qErr != nil {
			return qErr
		}
		if status != "completed" {
			return fmt.Errorf("%w: checkpoint %s is in status %q", ErrConflict, checkpointID, status)
		}
		_, uErr := tx.ExecContext(ctx, `UPDATE checkpoints SET label = ? WHERE sandbox_id = ? AND id = ?`, label, sandboxID, checkpointID)
		return uErr
	})
	if err != nil {
		return Checkpoint{}, err
	}
	return s.Get(ctx, sandboxID, checkpointID)
}

// DeleteCheckpoint deletes checkpoint metadata and decrements chunk_refs after checking
// pin/label/active-job/reference guards. Never removes blobs from BlobStore or lowers watermarks.
func (s *Service) DeleteCheckpoint(ctx context.Context, sandboxID, checkpointID string, opts DeleteOptions) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	if strings.TrimSpace(checkpointID) == "" {
		return fmt.Errorf("%w: checkpoint id required", ErrInvalidRequest)
	}
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return err
	}
	if opts.Reason == "" {
		opts.Reason = "manual"
	}
	if opts.Reason != "manual" && opts.Reason != "policy" {
		return fmt.Errorf("%w: invalid delete reason %q", ErrInvalidRequest, opts.Reason)
	}
	if opts.Actor == "" {
		opts.Actor = "api"
	}

	unlockOwner := s.rlockOwner(sb.OwnerID)
	defer unlockOwner()
	unlock := s.lockSandbox(sandboxID)
	defer unlock()

	return s.deleteCheckpointLocked(ctx, sandboxID, checkpointID, opts, "")
}

// Prune evaluates sandboxID's CheckpointPolicy on demand, verifies that the newest remaining
// checkpoint per scope is restorable, and deletes eligible old auto checkpoints.
func (s *Service) Prune(ctx context.Context, sandboxID string) (PruneResult, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return PruneResult{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return PruneResult{}, fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return PruneResult{}, err
	}

	unlockOwner := s.rlockOwner(sb.OwnerID)
	defer unlockOwner()
	unlock := s.lockSandbox(sandboxID)
	defer unlock()

	return s.pruneSandboxLocked(ctx, sb, "")
}

func (s *Service) pruneSandboxLocked(ctx context.Context, sb *sandbox.Sandbox, excludeJobID string) (PruneResult, error) {
	// Never prune while another checkpoint/restore/hydrate/evict job is queued or running on this sandbox.
	var otherJobs int
	if err := s.db.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM jobs
		 WHERE sandbox_id = ? AND id != ? AND status IN ('queued', 'running')
		   AND kind IN ('checkpoint.create', 'checkpoint.restore', 'sandbox.hydrate', 'sandbox.evict')`,
		sb.ID, excludeJobID,
	).Scan(&otherJobs); err != nil {
		return PruneResult{}, err
	}
	if otherJobs > 0 {
		return PruneResult{}, nil
	}

	rows, err := s.db.DB().QueryContext(
		ctx,
		`SELECT id, sandbox_id, owner_id, seq, scope, kind, label, pinned, expires_at,
		        manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
		        base_image_digest, entry_count, bytes_raw, bytes_stored, status, created_at, completed_at
		 FROM checkpoints WHERE sandbox_id = ? AND status = 'completed'`,
		sb.ID,
	)
	if err != nil {
		return PruneResult{}, fmt.Errorf("checkpoint: list for prune: %w", err)
	}
	var all []Checkpoint
	for rows.Next() {
		cp, sErr := scanCheckpointRow(rows)
		if sErr != nil {
			_ = rows.Close()
			return PruneResult{}, sErr
		}
		all = append(all, cp)
	}
	if rErr := rows.Err(); rErr != nil {
		_ = rows.Close()
		return PruneResult{}, rErr
	}
	_ = rows.Close()

	if len(all) == 0 {
		return PruneResult{}, nil
	}

	refs, err := s.loadReferencedCheckpoints(ctx, sb.ID)
	if err != nil {
		return PruneResult{}, err
	}
	activeCkpts, err := s.loadActiveJobCheckpoints(ctx, sb.ID)
	if err != nil {
		return PruneResult{}, err
	}

	keep, prune := ComputeRetentionPlan(all, sb.CheckpointPolicy, refs, activeCkpts)
	res := PruneResult{
		KeptCount: len(keep),
	}
	if len(prune) == 0 {
		return res, nil
	}

	newestByScope := make(map[manifest.ScopeKind]Checkpoint)
	for _, cp := range all {
		cur, exists := newestByScope[cp.Scope]
		if !exists || cp.Seq > cur.Seq {
			newestByScope[cp.Scope] = cp
		}
	}

	pruneByScope := make(map[manifest.ScopeKind][]Checkpoint)
	for _, cp := range prune {
		pruneByScope[cp.Scope] = append(pruneByScope[cp.Scope], cp)
	}

	var scopes []manifest.ScopeKind
	for sc := range pruneByScope {
		scopes = append(scopes, sc)
	}
	sort.Slice(scopes, func(i, j int) bool { return scopes[i] < scopes[j] })

	for _, sc := range scopes {
		newest, ok := newestByScope[sc]
		if !ok {
			continue
		}
		if vErr := s.verifyCheckpointRestorable(ctx, sb, newest); vErr != nil {
			s.logger.Warn("retention prune blocked: newest remaining checkpoint failed restorability verification",
				slog.String("sandbox_id", sb.ID),
				slog.String("scope", string(sc)),
				slog.String("checkpoint_id", newest.ID),
				slog.String("error", vErr.Error()),
			)
			s.emitEvent(context.WithoutCancel(ctx), events.EventCheckpointPruneBlocked, sb.OwnerID, sb.ID, excludeJobID, map[string]any{
				"scope":         sc,
				"checkpoint_id": newest.ID,
				"error":         vErr.Error(),
			})
			res.BlockedScopes = append(res.BlockedScopes, string(sc))
			res.KeptCount += len(pruneByScope[sc])
			continue
		}

		for _, cp := range pruneByScope[sc] {
			if dErr := s.deleteCheckpointLocked(ctx, sb.ID, cp.ID, DeleteOptions{
				Force:  false,
				Actor:  "retention",
				Reason: "policy",
			}, excludeJobID); dErr != nil {
				if errors.Is(dErr, ErrConflict) || errors.Is(dErr, ErrNotFound) {
					res.KeptCount++
					continue
				}
				return res, dErr
			}
			res.PrunedIDs = append(res.PrunedIDs, cp.ID)
		}
	}
	return res, nil
}

func (s *Service) deleteCheckpointLocked(ctx context.Context, sandboxID, checkpointID string, opts DeleteOptions, excludeJobID string) error {
	var cp Checkpoint
	var alreadyDeleting bool
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		row := tx.QueryRowContext(
			ctx,
			`SELECT id, sandbox_id, owner_id, seq, scope, kind, label, pinned, expires_at,
			        manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
			        base_image_digest, entry_count, bytes_raw, bytes_stored, status, created_at, completed_at
			 FROM checkpoints WHERE sandbox_id = ? AND id = ?`,
			sandboxID, checkpointID,
		)
		loaded, sErr := scanCheckpointRow(row)
		if errors.Is(sErr, sql.ErrNoRows) {
			return fmt.Errorf("%w: checkpoint %s", ErrNotFound, checkpointID)
		}
		if sErr != nil {
			return sErr
		}
		cp = loaded

		if cp.Status == "deleting" {
			alreadyDeleting = true
			return nil
		}
		if cp.Status != "completed" {
			return fmt.Errorf("%w: checkpoint %s has status %q", ErrConflict, cp.ID, cp.Status)
		}
		if (cp.Pinned || cp.Label != "") && !opts.Force {
			return fmt.Errorf("%w: checkpoint %s is pinned or labeled (force=true required)", ErrConflict, cp.ID)
		}

		var refCount int
		if qErr := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM checkpoint_references WHERE checkpoint_id = ?`, cp.ID).Scan(&refCount); qErr != nil {
			return qErr
		}
		if refCount > 0 {
			return fmt.Errorf("%w: checkpoint %s is referenced by %d dependent resource(s)", ErrConflict, cp.ID, refCount)
		}

		var activeRestores int
		if qErr := tx.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM restore_runs WHERE checkpoint_id = ? AND phase NOT IN ('completed', 'failed')`,
			cp.ID,
		).Scan(&activeRestores); qErr != nil {
			return qErr
		}
		if activeRestores > 0 {
			return fmt.Errorf("%w: checkpoint %s is in use by a running restore", ErrConflict, cp.ID)
		}

		var activeCkpts int
		if qErr := tx.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM checkpoint_runs WHERE checkpoint_id = ? AND phase NOT IN ('completed', 'failed')`,
			cp.ID,
		).Scan(&activeCkpts); qErr != nil {
			return qErr
		}
		if activeCkpts > 0 {
			return fmt.Errorf("%w: checkpoint %s is in use by a running checkpoint job", ErrConflict, cp.ID)
		}

		var otherJobs int
		if qErr := tx.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM jobs
			 WHERE sandbox_id = ? AND id != ? AND status IN ('queued', 'running')
			   AND kind IN ('checkpoint.create', 'checkpoint.restore', 'sandbox.hydrate', 'sandbox.evict')`,
			sandboxID, excludeJobID,
		).Scan(&otherJobs); qErr != nil {
			return qErr
		}
		if otherJobs > 0 {
			return fmt.Errorf("%w: cannot delete checkpoint %s while a lifecycle/checkpoint job is active for sandbox %s", ErrConflict, cp.ID, sandboxID)
		}

		res, uErr := tx.ExecContext(ctx, `UPDATE checkpoints SET status = 'deleting' WHERE id = ? AND status = 'completed'`, cp.ID)
		if uErr != nil {
			return uErr
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return fmt.Errorf("%w: concurrent checkpoint state change for %s", ErrConflict, cp.ID)
		}
		return nil
	})
	if err != nil {
		return err
	}

	if !alreadyDeleting {
		if err := s.fault(PhaseDeleteMarked, sandboxID); err != nil {
			return err
		}
	}

	nowNs := time.Now().UTC().UnixNano()
	if err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		return s.finishDeletingCheckpointTx(ctx, tx, cp, opts.Reason, opts.Actor, opts.Force, nowNs)
	}); err != nil {
		return err
	}

	s.emitEvent(context.WithoutCancel(ctx), events.EventCheckpointDeleted, cp.OwnerID, cp.SandboxID, "", map[string]any{
		"checkpoint_id": cp.ID,
		"scope":         cp.Scope,
		"seq":           cp.Seq,
		"reason":        opts.Reason,
		"force":         opts.Force,
	})
	return nil
}

func (s *Service) finishDeletingCheckpointTx(
	ctx context.Context,
	tx *sql.Tx,
	cp Checkpoint,
	reason, actor string,
	force bool,
	nowNs int64,
) error {
	var curStatus string
	err := tx.QueryRowContext(ctx, `SELECT status FROM checkpoints WHERE id = ?`, cp.ID).Scan(&curStatus)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM chunk_refs WHERE checkpoint_id = ?`, cp.ID); err != nil {
		return fmt.Errorf("checkpoint: delete chunk_refs: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM checkpoints WHERE id = ?`, cp.ID); err != nil {
		return fmt.Errorf("checkpoint: delete checkpoint row: %w", err)
	}
	if _, err := tx.ExecContext(
		ctx,
		`UPDATE sandboxes
		 SET last_checkpoint_id = COALESCE((
		         SELECT id FROM checkpoints WHERE sandbox_id = ? AND status = 'completed'
		         ORDER BY completed_at DESC, seq DESC LIMIT 1
		     ), ''),
		     updated_at = ?
		 WHERE id = ? AND last_checkpoint_id = ?`,
		cp.SandboxID, nowNs, cp.SandboxID, cp.ID,
	); err != nil {
		return fmt.Errorf("checkpoint: update last_checkpoint_id: %w", err)
	}

	outcome := "allowed"
	if force {
		outcome = "forced"
	}
	details, _ := json.Marshal(map[string]any{
		"checkpoint_id": cp.ID,
		"scope":         cp.Scope,
		"seq":           cp.Seq,
		"kind":          cp.Kind,
		"label":         cp.Label,
		"pinned":        cp.Pinned,
		"reason":        reason,
		"force":         force,
	})
	if _, err := tx.ExecContext(
		ctx,
		`INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
		 VALUES (?, ?, ?, 'checkpoint.delete', ?, ?, ?, ?)`,
		actor, cp.OwnerID, cp.SandboxID, "checkpoint/"+cp.ID, outcome, string(details), nowNs,
	); err != nil {
		return fmt.Errorf("checkpoint: write delete audit event: %w", err)
	}
	return nil
}

// VerifyRestorable re-verifies a committed checkpoint's manifest root signature
// and confirms every referenced manifest and data chunk exists in BlobStore.
func (s *Service) VerifyRestorable(ctx context.Context, sandboxID, checkpointID string) error {
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return fmt.Errorf("%w: sandbox %s", ErrNotFound, sandboxID)
		}
		return err
	}
	cp, err := s.Get(ctx, sandboxID, checkpointID)
	if err != nil {
		return err
	}
	if cp.Status != "completed" {
		return fmt.Errorf("%w: checkpoint %s is not completed (%s)", ErrConflict, checkpointID, cp.Status)
	}
	unlockOwner := s.rlockOwner(sb.OwnerID)
	defer unlockOwner()
	return s.verifyCheckpointRestorable(ctx, sb, cp)
}

func (s *Service) verifyCheckpointRestorable(ctx context.Context, sb *sandbox.Sandbox, cp Checkpoint) error {
	kp, err := s.resolveKeyProvider()
	if err != nil {
		return err
	}

	sealedRoot, err := s.fetchBlobWithRetry(ctx, sb.OwnerID, cp.ManifestBlobID)
	if err != nil {
		return fmt.Errorf("fetch manifest root %s: %w", cp.ManifestBlobID, err)
	}
	rootKeyID, err := crypto.ExtractKeyID(sealedRoot)
	if err != nil {
		return fmt.Errorf("inspect manifest root %s header: %w", cp.ManifestBlobID, err)
	}
	manKey, err := keys.ResolveKeyByID(ctx, kp, sb.OwnerID, keys.PurposeManifest, rootKeyID)
	if err != nil {
		return fmt.Errorf("derive manifest key: %w", err)
	}
	defer manKey.Zeroize()
	root, _, err := manifest.OpenRoot(s.sealer, manKey, sb.OwnerID, sb.ID, cp.Scope, cp.ManifestBlobID, cp.ManifestSHA256, sealedRoot)
	if err != nil {
		return fmt.Errorf("verify manifest root %s: %w", cp.ManifestBlobID, err)
	}
	if root.Seq != cp.Seq || root.TreeSummaryHash != cp.TreeSummaryHash {
		return fmt.Errorf("manifest root metadata mismatch for %s", cp.ID)
	}

	seen := make(map[string]struct{})
	seen[cp.ManifestBlobID] = struct{}{}
	for _, mc := range root.Chunks {
		seen[mc.ChunkID] = struct{}{}
	}

	rows, err := s.db.DB().QueryContext(ctx, `SELECT chunk_id FROM chunk_refs WHERE checkpoint_id = ?`, cp.ID)
	if err != nil {
		return fmt.Errorf("query chunk_refs: %w", err)
	}
	for rows.Next() {
		var cid string
		if sErr := rows.Scan(&cid); sErr != nil {
			_ = rows.Close()
			return sErr
		}
		seen[cid] = struct{}{}
	}
	if rErr := rows.Err(); rErr != nil {
		_ = rows.Close()
		return rErr
	}
	_ = rows.Close()

	allIDs := make([]string, 0, len(seen))
	for id := range seen {
		allIDs = append(allIDs, id)
	}
	sort.Strings(allIDs)

	for start := 0; start < len(allIDs); start += blobstore.MaxCheckBatch {
		end := min(start+blobstore.MaxCheckBatch, len(allIDs))
		missing, cErr := s.checkWithRetry(ctx, sb.OwnerID, allIDs[start:end])
		if cErr != nil {
			return fmt.Errorf("check chunks in blobstore: %w", cErr)
		}
		if len(missing) > 0 {
			return fmt.Errorf("missing %d chunk(s) in blobstore (first=%s)", len(missing), missing[0])
		}
	}
	return nil
}

func (s *Service) fetchBlobWithRetry(ctx context.Context, ownerID, blobID string) ([]byte, error) {
	var data []byte
	err := s.withRetry(ctx, func() error {
		rc, gErr := s.blobs.Get(ctx, ownerID, blobID)
		if gErr != nil {
			return gErr
		}
		defer func() { _ = rc.Close() }()
		raw, rErr := io.ReadAll(io.LimitReader(rc, crypto.HardMaxPlaintextSize+4096+1))
		if rErr != nil {
			return rErr
		}
		if int64(len(raw)) > crypto.HardMaxPlaintextSize+4096 {
			return fmt.Errorf("blob %s exceeds maximum size", blobID)
		}
		data = raw
		return nil
	})
	return data, err
}

func (s *Service) loadReferencedCheckpoints(ctx context.Context, sandboxID string) (map[string]bool, error) {
	rows, err := s.db.DB().QueryContext(
		ctx,
		`SELECT r.checkpoint_id
		 FROM checkpoint_references r
		 JOIN checkpoints c ON c.id = r.checkpoint_id
		 WHERE c.sandbox_id = ?`,
		sandboxID,
	)
	if err != nil {
		return nil, fmt.Errorf("checkpoint: query checkpoint_references: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := make(map[string]bool)
	for rows.Next() {
		var id string
		if sErr := rows.Scan(&id); sErr != nil {
			return nil, sErr
		}
		out[id] = true
	}
	return out, rows.Err()
}

func (s *Service) loadActiveJobCheckpoints(ctx context.Context, sandboxID string) (map[string]bool, error) {
	out := make(map[string]bool)
	for _, q := range []string{
		`SELECT checkpoint_id FROM restore_runs WHERE sandbox_id = ? AND phase NOT IN ('completed', 'failed')`,
		`SELECT checkpoint_id FROM checkpoint_runs WHERE sandbox_id = ? AND phase NOT IN ('completed', 'failed')`,
	} {
		rows, err := s.db.DB().QueryContext(ctx, q, sandboxID)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if sErr := rows.Scan(&id); sErr != nil {
				_ = rows.Close()
				return nil, sErr
			}
			if id != "" {
				out[id] = true
			}
		}
		if rErr := rows.Err(); rErr != nil {
			_ = rows.Close()
			return nil, rErr
		}
		_ = rows.Close()
	}
	return out, nil
}
