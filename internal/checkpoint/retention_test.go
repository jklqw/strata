//go:build linux

package checkpoint_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
)

func TestComputeRetentionPlanTableAndFloors(t *testing.T) {
	t.Parallel()
	baseTime := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	mkCP := func(id string, seq uint64, scope manifest.ScopeKind, kind, label string, pinned bool, dayOffset int) checkpoint.Checkpoint {
		return checkpoint.Checkpoint{
			ID:        id,
			SandboxID: "sbx_1",
			OwnerID:   "u_1",
			Seq:       seq,
			Scope:     scope,
			Kind:      kind,
			Label:     label,
			Pinned:    pinned,
			Status:    "completed",
			CreatedAt: baseTime.Add(time.Duration(dayOffset) * 24 * time.Hour),
		}
	}

	cases := []struct {
		name       string
		input      []checkpoint.Checkpoint
		policy     sandbox.CheckpointPolicy
		refs       map[string]bool
		activeJobs map[string]bool
		wantPruned []string
	}{
		{
			name: "safety floor keeps newest 2 per scope even with keep_last_auto=0",
			input: []checkpoint.Checkpoint{
				mkCP("s1", 1, manifest.ScopeSystem, checkpoint.KindAuto, "", false, -3),
				mkCP("s2", 2, manifest.ScopeSystem, checkpoint.KindAuto, "", false, -2),
				mkCP("s3", 3, manifest.ScopeSystem, checkpoint.KindAuto, "", false, -1),
				mkCP("h1", 1, manifest.ScopeHome, checkpoint.KindAuto, "", false, -3),
				mkCP("h2", 2, manifest.ScopeHome, checkpoint.KindAuto, "", false, -2),
				mkCP("h3", 3, manifest.ScopeHome, checkpoint.KindAuto, "", false, -1),
			},
			policy:     sandbox.CheckpointPolicy{KeepLastAuto: 0},
			wantPruned: []string{"h1", "s1"},
		},
		{
			name: "manual labeled pinned referenced and active job checkpoints never pruned",
			input: []checkpoint.Checkpoint{
				mkCP("c1_manual", 1, manifest.ScopeHome, checkpoint.KindManual, "", false, -10),
				mkCP("c2_labeled", 2, manifest.ScopeHome, checkpoint.KindAuto, "release-1", false, -9),
				mkCP("c3_pinned", 3, manifest.ScopeHome, checkpoint.KindAuto, "", true, -8),
				mkCP("c4_clone_ref", 4, manifest.ScopeHome, checkpoint.KindAuto, "", false, -7),
				mkCP("c5_active_job", 5, manifest.ScopeHome, checkpoint.KindAuto, "", false, -6),
				mkCP("c6_pruned", 6, manifest.ScopeHome, checkpoint.KindAuto, "", false, -5),
				mkCP("c7_keep", 7, manifest.ScopeHome, checkpoint.KindAuto, "", false, -1),
				mkCP("c8_keep", 8, manifest.ScopeHome, checkpoint.KindAuto, "", false, 0),
			},
			policy:     sandbox.CheckpointPolicy{KeepLastAuto: 2},
			refs:       map[string]bool{"c4_clone_ref": true},
			activeJobs: map[string]bool{"c5_active_job": true},
			wantPruned: []string{"c6_pruned"},
		},
		{
			name: "daily and weekly retention keep newest per bucket",
			input: []checkpoint.Checkpoint{
				// Week 49 (2026-12-01..2026-12-06): day -12 and day -11
				mkCP("w49_d1", 1, manifest.ScopeHome, checkpoint.KindAuto, "", false, -12),
				mkCP("w49_d2", 2, manifest.ScopeHome, checkpoint.KindAuto, "", false, -11),
				// Week 50 (2026-12-07..2026-12-13): day -3 (two checkpoints), day -1, day 0
				mkCP("w50_d3_a", 3, manifest.ScopeHome, checkpoint.KindAuto, "", false, -3),
				mkCP("w50_d3_b", 4, manifest.ScopeHome, checkpoint.KindAuto, "", false, -3),
				mkCP("w50_d1", 5, manifest.ScopeHome, checkpoint.KindAuto, "", false, -1),
				mkCP("w50_d0", 6, manifest.ScopeHome, checkpoint.KindAuto, "", false, 0),
			},
			// keep_last_auto=2 keeps w50_d0, w50_d1; keep_daily=3 adds w50_d3_b (newest on day -3);
			// keep_weekly=2 keeps w50_d0 (W50) and w49_d2 (W49). Only w49_d1 and w50_d3_a should be pruned.
			policy:     sandbox.CheckpointPolicy{KeepLastAuto: 2, KeepDaily: 3, KeepWeekly: 2},
			wantPruned: []string{"w49_d1", "w50_d3_a"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			keep, prune := checkpoint.ComputeRetentionPlan(tc.input, tc.policy, tc.refs, tc.activeJobs)
			gotPruned := make([]string, len(prune))
			for i, cp := range prune {
				gotPruned[i] = cp.ID
			}
			if strings.Join(gotPruned, ",") != strings.Join(tc.wantPruned, ",") {
				t.Fatalf("pruned = %v, want %v (kept=%d)", gotPruned, tc.wantPruned, len(keep))
			}
		})
	}
}

func TestRetentionVerifyBeforePruneAndAutoPrune(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	sb := &sandbox.Sandbox{
		ID:               "sbx_ret",
		OwnerID:          "u_ret",
		Name:             "ret",
		Username:         "alice",
		UID:              10000,
		Image:            "ubuntu-24.04@1.0.1",
		State:            sandbox.StateStopped,
		CheckpointPolicy: sandbox.CheckpointPolicy{KeepLastAuto: 2},
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)

	// Create 3 auto checkpoints first (seq 1..3), then remove a blob from seq 3 BEFORE creating seq 4?
	// Better: create 3 auto checkpoints (seq 1..3 -> prunes seq 1 automatically), then verify seq 2..3 remain.
	// Then disable auto-prune momentarily via policy=5 to create seq 4 & 5, corrupt seq 5 in BlobStore,
	// switch policy back to 2, and verify Prune is BLOCKED and emits checkpoint.prune_blocked!
	h.sandboxes.mu.Lock()
	h.sandboxes.sbs[sb.ID].CheckpointPolicy = sandbox.CheckpointPolicy{KeepLastAuto: 5}
	h.sandboxes.mu.Unlock()

	var cps []checkpoint.Checkpoint
	for i := 1; i <= 4; i++ {
		if err := os.WriteFile(filepath.Join(sbDir, "home", fmt.Sprintf("f%d.txt", i)), []byte(fmt.Sprintf("payload-%d", i)), 0o644); err != nil {
			t.Fatal(err)
		}
		j, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{
			Scope: string(manifest.ScopeHome),
			Kind:  checkpoint.KindAuto,
		}, "")
		if err != nil {
			t.Fatal(err)
		}
		done := waitJobDone(t, h.runner, j.ID)
		if done.Status != jobs.StatusCompleted {
			t.Fatalf("ckpt %d failed: %s", i, done.ErrorMsg)
		}
		var res checkpoint.CreateResult
		_ = json.Unmarshal(done.Result, &res)
		cps = append(cps, res.Checkpoints[0])
	}

	// Switch policy to keep_last_auto=2, but delete newest checkpoint's manifest blob from BlobStore!
	h.sandboxes.mu.Lock()
	h.sandboxes.sbs[sb.ID].CheckpointPolicy = sandbox.CheckpointPolicy{KeepLastAuto: 2}
	h.sandboxes.mu.Unlock()

	newest := cps[3]
	rc, err := h.blobs.Get(ctx, sb.OwnerID, newest.ManifestBlobID)
	if err != nil {
		t.Fatal(err)
	}
	manifestCopy, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := h.blobs.Delete(ctx, sb.OwnerID, newest.ManifestBlobID); err != nil {
		t.Fatal(err)
	}

	pruneRes, err := h.svc.Prune(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pruneRes.PrunedIDs) != 0 || len(pruneRes.BlockedScopes) != 1 || pruneRes.BlockedScopes[0] != "home" {
		t.Fatalf("expected prune to be blocked on home scope, got %+v", pruneRes)
	}
	// Verify all 4 checkpoints still exist and event was emitted.
	listed, err := h.svc.List(ctx, sb.ID, string(manifest.ScopeHome))
	if err != nil || len(listed) != 4 {
		t.Fatalf("expected 4 checkpoints intact after blocked prune, got %d (err=%v)", len(listed), err)
	}
	var blockedEvents int
	if err := h.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE sandbox_id = ? AND type = ?`, sb.ID, events.EventCheckpointPruneBlocked).Scan(&blockedEvents); err != nil || blockedEvents == 0 {
		t.Fatalf("expected checkpoint.prune_blocked event, got %d (err=%v)", blockedEvents, err)
	}

	// Restore the missing manifest blob -> Prune must now delete seq 1 and 2, keeping 3 and 4,
	// without lowering manifest_watermarks.highest_seq or deleting any blobs from BlobStore!
	if err := h.blobs.Put(ctx, sb.OwnerID, newest.ManifestBlobID, strings.NewReader(string(manifestCopy)), int64(len(manifestCopy))); err != nil {
		t.Fatal(err)
	}
	pruneRes2, err := h.svc.Prune(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pruneRes2.PrunedIDs) != 2 {
		t.Fatalf("expected 2 pruned checkpoints, got %+v", pruneRes2)
	}
	listed2, err := h.svc.List(ctx, sb.ID, string(manifest.ScopeHome))
	if err != nil || len(listed2) != 2 {
		t.Fatalf("expected 2 remaining checkpoints, got %d (err=%v)", len(listed2), err)
	}

	// Verify chunk_refs for pruned checkpoints are removed, audit rows exist, and watermark stayed at 4!
	var refsRemaining int
	if err := h.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM chunk_refs WHERE checkpoint_id IN (?, ?)`, cps[0].ID, cps[1].ID).Scan(&refsRemaining); err != nil || refsRemaining != 0 {
		t.Fatalf("expected 0 chunk_refs for pruned checkpoints, got %d (err=%v)", refsRemaining, err)
	}
	var wmSeq int64
	if err := h.db.DB().QueryRowContext(ctx, `SELECT highest_seq FROM manifest_watermarks WHERE sandbox_id = ? AND kind = 'home'`, sb.ID).Scan(&wmSeq); err != nil || wmSeq != 4 {
		t.Fatalf("expected watermark seq=4 after prune, got %d (err=%v)", wmSeq, err)
	}
	var auditPolicy int
	if err := h.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE sandbox_id = ? AND action = 'checkpoint.delete' AND details_json LIKE '%"reason":"policy"%'`, sb.ID).Scan(&auditPolicy); err != nil || auditPolicy != 2 {
		t.Fatalf("expected 2 policy delete audit rows, got %d (err=%v)", auditPolicy, err)
	}
	// Blobs for pruned checkpoint MUST still exist in BlobStore (GC is S058).
	missing, err := h.blobs.Check(ctx, sb.OwnerID, []string{cps[0].ManifestBlobID})
	if err != nil || len(missing) != 0 {
		t.Fatalf("retention deletion must NOT delete blobs from BlobStore (missing=%v err=%v)", missing, err)
	}
}

func TestDeleteGuardsCrashReconcileAndHTTPAPI(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	sb := &sandbox.Sandbox{
		ID:               "sbx_del",
		OwnerID:          "u_del",
		Name:             "del",
		Username:         "alice",
		UID:              10000,
		Image:            "ubuntu-24.04@1.0.1",
		State:            sandbox.StateStopped,
		CheckpointPolicy: sandbox.DefaultCheckpointPolicy(),
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	_ = os.WriteFile(filepath.Join(sbDir, "home", "a.txt"), []byte("hello"), 0o644)

	j1, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome), Label: "v1"}, "")
	if err != nil {
		t.Fatal(err)
	}
	d1 := waitJobDone(t, h.runner, j1.ID)
	var cr1 checkpoint.CreateResult
	_ = json.Unmarshal(d1.Result, &cr1)
	cp1 := cr1.Checkpoints[0]

	mux := http.NewServeMux()
	checkpoint.RegisterRoutes(mux, checkpoint.HandlerOptions{Service: h.svc})

	// 1. Deleting labeled checkpoint without ?force=true -> 409 Conflict.
	recNoForce := httptest.NewRecorder()
	mux.ServeHTTP(recNoForce, httptest.NewRequestWithContext(ctx, http.MethodDelete, "/v1/sandboxes/"+sb.ID+"/checkpoints/"+cp1.ID, nil))
	if recNoForce.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting labeled checkpoint without force, got %d: %s", recNoForce.Code, recNoForce.Body.String())
	}

	// 2. Pin / unpin / label via HTTP API.
	recPin := httptest.NewRecorder()
	mux.ServeHTTP(recPin, httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/sandboxes/"+sb.ID+"/checkpoints/"+cp1.ID+":pin", nil))
	if recPin.Code != http.StatusOK {
		t.Fatalf("pin status=%d: %s", recPin.Code, recPin.Body.String())
	}
	recClearLbl := httptest.NewRecorder()
	mux.ServeHTTP(recClearLbl, httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/sandboxes/"+sb.ID+"/checkpoints/"+cp1.ID+":label", strings.NewReader(`{"label":""}`)))
	if recClearLbl.Code != http.StatusOK {
		t.Fatalf("clear label status=%d: %s", recClearLbl.Code, recClearLbl.Body.String())
	}
	// Still pinned, so delete without force -> 409.
	recPinnedDel := httptest.NewRecorder()
	mux.ServeHTTP(recPinnedDel, httptest.NewRequestWithContext(ctx, http.MethodDelete, "/v1/sandboxes/"+sb.ID+"/checkpoints/"+cp1.ID, nil))
	if recPinnedDel.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting pinned checkpoint without force, got %d", recPinnedDel.Code)
	}
	// Unpin -> still protected if clone reference exists!
	recUnpin := httptest.NewRecorder()
	mux.ServeHTTP(recUnpin, httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/sandboxes/"+sb.ID+"/checkpoints/"+cp1.ID+":unpin", nil))
	if recUnpin.Code != http.StatusOK {
		t.Fatalf("unpin status=%d", recUnpin.Code)
	}

	// 3. Fake clone reference in checkpoint_references blocks deletion even with ?force=true!
	nowNs := time.Now().UTC().UnixNano()
	if _, err := h.db.DB().ExecContext(
		ctx,
		`INSERT INTO checkpoint_references (checkpoint_id, ref_kind, ref_id, created_at) VALUES (?, 'clone', 'sbx_clone1', ?)`,
		cp1.ID, nowNs,
	); err != nil {
		t.Fatal(err)
	}
	recCloneBlocked := httptest.NewRecorder()
	mux.ServeHTTP(recCloneBlocked, httptest.NewRequestWithContext(ctx, http.MethodDelete, "/v1/sandboxes/"+sb.ID+"/checkpoints/"+cp1.ID+"?force=true", nil))
	if recCloneBlocked.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting clone-referenced checkpoint even with force, got %d: %s", recCloneBlocked.Code, recCloneBlocked.Body.String())
	}
	_, _ = h.db.DB().ExecContext(ctx, `DELETE FROM checkpoint_references WHERE checkpoint_id = ?`, cp1.ID)

	// 4. Active restore_runs row blocks deletion.
	if _, err := h.db.DB().ExecContext(
		ctx,
		`INSERT INTO restore_runs (job_id, sandbox_id, owner_id, checkpoint_id, scope, phase, stage_rel, updated_at)
		 VALUES ('job_fake_restore', ?, ?, ?, 'home', 'materialize', '.stage', ?)`,
		sb.ID, sb.OwnerID, cp1.ID, nowNs,
	); err != nil {
		t.Fatal(err)
	}
	recRestoreBlocked := httptest.NewRecorder()
	mux.ServeHTTP(recRestoreBlocked, httptest.NewRequestWithContext(ctx, http.MethodDelete, "/v1/sandboxes/"+sb.ID+"/checkpoints/"+cp1.ID, nil))
	if recRestoreBlocked.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting checkpoint with active restore_runs, got %d", recRestoreBlocked.Code)
	}
	_, _ = h.db.DB().ExecContext(ctx, `DELETE FROM restore_runs WHERE job_id = 'job_fake_restore'`)

	// 5. Crash injection mid-deletion (PhaseDeleteMarked): leaves status='deleting',
	// then Reconcile finishes deleting chunk_refs, checkpoint row, and writes audit!
	h.faultPhase.Store(checkpoint.PhaseDeleteMarked)
	err = h.svc.DeleteCheckpoint(ctx, sb.ID, cp1.ID, checkpoint.DeleteOptions{Force: false, Actor: "ops", Reason: "manual"})
	if err == nil || !strings.Contains(err.Error(), "injected crash at phase delete_marked") {
		t.Fatalf("expected injected fault on PhaseDeleteMarked, got %v", err)
	}
	h.faultPhase.Store("")

	gotMid, err := h.svc.Get(ctx, sb.ID, cp1.ID)
	if err != nil || gotMid.Status != "deleting" {
		t.Fatalf("expected checkpoint stuck in status=deleting mid-crash, got %+v (err=%v)", gotMid, err)
	}
	// List must hide deleting rows.
	listedMid, err := h.svc.List(ctx, sb.ID, "")
	if err != nil || len(listedMid) != 0 {
		t.Fatalf("expected deleting checkpoint hidden from List, got %d (err=%v)", len(listedMid), err)
	}

	// Reconcile completes the half-done deletion idempotently.
	if err := h.svc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if _, err := h.svc.Get(ctx, sb.ID, cp1.ID); !errors.Is(err, checkpoint.ErrNotFound) {
		t.Fatalf("expected checkpoint deleted after Reconcile, got %v", err)
	}
	var refsAfter, auditsAfter int
	_ = h.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM chunk_refs WHERE checkpoint_id = ?`, cp1.ID).Scan(&refsAfter)
	_ = h.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE sandbox_id = ? AND action = 'checkpoint.delete'`, sb.ID).Scan(&auditsAfter)
	if refsAfter != 0 || auditsAfter != 1 {
		t.Fatalf("expected 0 chunk_refs and 1 audit row after Reconcile, got refs=%d audits=%d", refsAfter, auditsAfter)
	}

	// Reconcile again is idempotent.
	if err := h.svc.Reconcile(ctx); err != nil {
		t.Fatalf("second Reconcile failed: %v", err)
	}
}

func TestConcurrencyCheckpointVsPruneAndDelete(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	sb := &sandbox.Sandbox{
		ID:               "sbx_conc",
		OwnerID:          "u_conc",
		Name:             "conc",
		Username:         "alice",
		UID:              10000,
		Image:            "ubuntu-24.04@1.0.1",
		State:            sandbox.StateStopped,
		CheckpointPolicy: sandbox.CheckpointPolicy{KeepLastAuto: 2},
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	_ = os.WriteFile(filepath.Join(sbDir, "home", "seed.txt"), []byte("seed"), 0o644)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 5 {
			_ = os.WriteFile(filepath.Join(sbDir, "home", fmt.Sprintf("c%d.txt", i)), []byte(fmt.Sprintf("val-%d", i)), 0o644)
			j, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{
				Scope: string(manifest.ScopeHome),
				Kind:  checkpoint.KindAuto,
			}, "")
			if err == nil {
				_ = waitJobDone(t, h.runner, j.ID)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 8 {
			_, _ = h.svc.Prune(ctx, sb.ID)
			time.Sleep(5 * time.Millisecond)
		}
	}()
	wg.Wait()

	listed, err := h.svc.List(ctx, sb.ID, string(manifest.ScopeHome))
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) < 2 {
		t.Fatalf("safety floor violated under concurrency: only %d checkpoints remain", len(listed))
	}
}
