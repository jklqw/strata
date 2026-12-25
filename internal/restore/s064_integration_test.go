//go:build integration && linux

package restore_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
	_ "modernc.org/sqlite"
)

func compareIndMaps(wantMap, gotMap map[string]indEntry) error {
	if len(wantMap) != len(gotMap) {
		var missing, extra []string
		for k := range wantMap {
			if _, ok := gotMap[k]; !ok {
				missing = append(missing, k)
			}
		}
		for k := range gotMap {
			if _, ok := wantMap[k]; !ok {
				extra = append(extra, k)
			}
		}
		sort.Strings(missing)
		sort.Strings(extra)
		return fmt.Errorf("entry count mismatch: want=%d got=%d missing=%q extra=%q", len(wantMap), len(gotMap), missing, extra)
	}
	wantInodeToGroup := make(map[uint64]string)
	gotInodeToGroup := make(map[uint64]string)

	keysList := make([]string, 0, len(wantMap))
	for k := range wantMap {
		keysList = append(keysList, k)
	}
	sort.Strings(keysList)

	for _, rel := range keysList {
		w := wantMap[rel]
		g, ok := gotMap[rel]
		if !ok {
			return fmt.Errorf("missing path %x", []byte(rel))
		}
		if w.kind != g.kind {
			return fmt.Errorf("%q kind mismatch: want=%s got=%s", rel, w.kind, g.kind)
		}
		if w.mode != g.mode || w.uid != g.uid || w.gid != g.gid || w.size != g.size || w.mtimeNs != g.mtimeNs {
			return fmt.Errorf("%q meta mismatch: want=(mode=%o uid=%d gid=%d sz=%d mt=%d) got=(mode=%o uid=%d gid=%d sz=%d mt=%d)",
				rel, w.mode, w.uid, w.gid, w.size, w.mtimeNs, g.mode, g.uid, g.gid, g.size, g.mtimeNs)
		}
		if w.linkTarget != g.linkTarget {
			return fmt.Errorf("%q symlink target mismatch: want=%q got=%q", rel, w.linkTarget, g.linkTarget)
		}
		if w.sha256 != g.sha256 {
			return fmt.Errorf("%q content hash mismatch: want=%s got=%s", rel, w.sha256, g.sha256)
		}
		if w.kind == "file" {
			if w.nlink != g.nlink {
				return fmt.Errorf("%q nlink mismatch: want=%d got=%d", rel, w.nlink, g.nlink)
			}
			wGrp, wHas := wantInodeToGroup[w.inodeID]
			gGrp, gHas := gotInodeToGroup[g.inodeID]
			if wHas != gHas || (wHas && wGrp != gGrp) {
				return fmt.Errorf("%q hardlink inode equivalence mismatch: wantGrp=%q gotGrp=%q", rel, wGrp, gGrp)
			}
			if !wHas {
				wantInodeToGroup[w.inodeID] = rel
				gotInodeToGroup[g.inodeID] = rel
			}
			if len(w.extents) != len(g.extents) {
				return fmt.Errorf("%q sparse extent count mismatch: want=%v got=%v", rel, w.extents, g.extents)
			}
			for i := range w.extents {
				if w.extents[i] != g.extents[i] {
					return fmt.Errorf("%q extent[%d] mismatch: want=%+v got=%+v", rel, i, w.extents[i], g.extents[i])
				}
			}
		}
		if len(w.xattrs) != len(g.xattrs) {
			return fmt.Errorf("%q xattr count mismatch: want=%v got=%v", rel, w.xattrs, g.xattrs)
		}
		for xk, xv := range w.xattrs {
			if gv, ok := g.xattrs[xk]; !ok || gv != xv {
				return fmt.Errorf("%q xattr[%q] mismatch: want=%q got=%q", rel, xk, xv, gv)
			}
		}
	}
	return nil
}

func clearDirContents(dir string) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, ent := range ents {
		if err := os.RemoveAll(filepath.Join(dir, ent.Name())); err != nil {
			return err
		}
	}
	return nil
}

func TestS064RoundTripProperty50SeedsVM(t *testing.T) {
	testharness.Require(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	d := startVMHarness(t, ctx, "xfs-prjquota")

	sb, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_s064_vm",
		Name:     "prop-50",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:  512,
			CPUMillis: 500,
			PIDs:      256,
			DiskMB:    2048,
		},
	})
	if err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.cli.DeleteSandbox(context.Background(), sb.ID, true)
	})

	upperDir := filepath.Join(d.workRoot, "sandboxes", sb.ID, "upper")
	const numSeeds = 50
	for seed := int64(1); seed <= numSeeds; seed++ {
		if err := clearDirContents(upperDir); err != nil {
			t.Fatalf("seed=%d clear upper: %v", seed, err)
		}
		rng := rand.New(rand.NewSource(seed * 7919)) //nolint:gosec // deterministic seeded fuzz generator
		generateRandomTree(t, rng, upperDir, true, true, sb.UsernsUIDBase)

		wantMap := collectIndependentTree(t, upperDir, sb.UsernsUIDBase)

		ckptResp, err := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{
			Scope: "system",
			Kind:  "manual",
			Mode:  "consistent",
		}, fmt.Sprintf("s064-vm-seed-%d", seed))
		if err != nil {
			t.Fatalf("seed=%d CreateCheckpoint: %v", seed, err)
		}
		cJob, err := d.cli.WaitJob(ctx, ckptResp.JobID, 50*time.Millisecond, nil)
		if err != nil || cJob.Status != "completed" {
			t.Fatalf("seed=%d checkpoint job failed: err=%v status=%s msg=%s", seed, err, cJob.Status, cJob.ErrorMsg)
		}
		var cRes client.CreateCheckpointResult
		if err := json.Unmarshal(cJob.Result, &cRes); err != nil {
			t.Fatalf("seed=%d unmarshal CreateCheckpointResult: %v", seed, err)
		}
		if len(cRes.Checkpoints) != 1 {
			t.Fatalf("seed=%d expected 1 checkpoint, got %d", seed, len(cRes.Checkpoints))
		}
		cid := cRes.Checkpoints[0].ID

		if err := clearDirContents(upperDir); err != nil {
			t.Fatalf("seed=%d wipe upper before restore: %v", seed, err)
		}

		rstResp, err := d.cli.RestoreCheckpoint(ctx, sb.ID, cid, client.RestoreCheckpointRequest{Force: true}, fmt.Sprintf("s064-vm-rst-%d", seed))
		if err != nil {
			t.Fatalf("seed=%d RestoreCheckpoint: %v", seed, err)
		}
		rJob, err := d.cli.WaitJob(ctx, rstResp.JobID, 50*time.Millisecond, nil)
		if err != nil || rJob.Status != "completed" {
			t.Fatalf("seed=%d restore job failed: err=%v status=%s msg=%s", seed, err, rJob.Status, rJob.ErrorMsg)
		}

		gotMap := collectIndependentTree(t, upperDir, sb.UsernsUIDBase)
		if cmpErr := compareIndMaps(wantMap, gotMap); cmpErr != nil {
			t.Fatalf("seed=%d real VM overlay+xfs round-trip mismatch: %v", seed, cmpErr)
		}
	}

	if _, err := d.cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("purge sandbox: %v", err)
	}
	d.stop(syscall.SIGTERM)
}

func assertVMSQLiteInvariants(t *testing.T, ctx context.Context, dbPath, blobsDir, ownerID string) {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatalf("open sqlite %s: %v", dbPath, err)
	}
	defer func() { _ = db.Close() }()

	var inflight int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM inflight_run_chunks`).Scan(&inflight); err != nil {
		t.Fatalf("query inflight_run_chunks: %v", err)
	}
	if inflight != 0 {
		t.Fatalf("leaked %d inflight_run_chunks rows after restart", inflight)
	}

	rows, err := db.QueryContext(ctx, `SELECT id, owner_id, manifest_blob_id FROM checkpoints WHERE status = 'completed'`)
	if err != nil {
		t.Fatalf("query completed checkpoints: %v", err)
	}
	type rowT struct{ id, owner, blob string }
	var ckpts []rowT
	for rows.Next() {
		var r rowT
		if sErr := rows.Scan(&r.id, &r.owner, &r.blob); sErr != nil {
			_ = rows.Close()
			t.Fatal(sErr)
		}
		ckpts = append(ckpts, r)
	}
	_ = rows.Close()

	bs, err := blobstore.NewLocalFS(blobsDir)
	if err != nil {
		t.Fatalf("open blobstore %s: %v", blobsDir, err)
	}
	for _, r := range ckpts {
		if r.owner != ownerID {
			continue
		}
		if missing, err := bs.Check(ctx, r.owner, []string{r.blob}); err != nil || len(missing) != 0 {
			t.Fatalf("checkpoint %s missing manifest blob %s: missing=%v err=%v", r.id, r.blob, missing, err)
		}
		cRows, cErr := db.QueryContext(ctx, `SELECT chunk_id FROM chunk_refs WHERE checkpoint_id = ?`, r.id)
		if cErr != nil {
			t.Fatal(cErr)
		}
		var cids []string
		for cRows.Next() {
			var cid string
			if sErr := cRows.Scan(&cid); sErr != nil {
				_ = cRows.Close()
				t.Fatal(sErr)
			}
			cids = append(cids, cid)
		}
		_ = cRows.Close()
		if len(cids) > 0 {
			if missing, err := bs.Check(ctx, r.owner, cids); err != nil || len(missing) != 0 {
				t.Fatalf("checkpoint %s missing data chunks: missing=%v err=%v", r.id, missing, err)
			}
		}
	}
}

func TestS064CrashMatrixSIGKILLVM(t *testing.T) {
	testharness.Require(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	d := startVMHarness(t, ctx, "xfs-prjquota")

	const ownerID = "u_s064_sigkill"
	sb, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  ownerID,
		Name:     "crash-vm",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:  512,
			CPUMillis: 500,
			PIDs:      256,
			DiskMB:    2048,
		},
	})
	if err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	t.Cleanup(func() {
		_, _ = d.cli.DeleteSandbox(context.Background(), sb.ID, true)
	})

	// Seed 24 MiB incompressible payload in upper & home so operations span multiple chunks and overlap SIGKILL reliably.
	sbDir := filepath.Join(d.workRoot, "sandboxes", sb.ID)
	bigData := make([]byte, 24*1024*1024)
	rng := rand.New(rand.NewSource(99991)) //nolint:gosec // test payload
	rng.Read(bigData)
	sum := sha256.Sum256(bigData)
	wantSHA := hex.EncodeToString(sum[:])

	upperOpt := filepath.Join(sbDir, "upper", "opt")
	upperFile := filepath.Join(upperOpt, "big.bin")
	if err := os.MkdirAll(upperOpt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(upperFile, bigData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(upperOpt, int(sb.UsernsUIDBase), int(sb.UsernsUIDBase)); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(upperFile, int(sb.UsernsUIDBase), int(sb.UsernsUIDBase)); err != nil {
		t.Fatal(err)
	}
	homeFile := filepath.Join(sbDir, "home", "big-home.bin")
	if err := os.WriteFile(homeFile, bigData, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(homeFile, int(sb.UsernsUIDBase+1000), int(sb.UsernsUIDBase+1000)); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(d.workRoot, "strata.db")

	// Baseline durable checkpoints.
	baseCkpt, err := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{
		Scope: "both", Kind: "manual", Mode: "consistent",
	}, "s064-sigkill-base")
	if err != nil {
		t.Fatal(err)
	}
	baseJob, wErr := d.cli.WaitJob(ctx, baseCkpt.JobID, 50*time.Millisecond, nil)
	if wErr != nil || baseJob.Status != "completed" {
		t.Fatalf("baseline checkpoint failed: err=%v status=%s msg=%s", wErr, baseJob.Status, baseJob.ErrorMsg)
	}
	var baseRes client.CreateCheckpointResult
	if err := json.Unmarshal(baseJob.Result, &baseRes); err != nil || len(baseRes.Checkpoints) < 1 {
		t.Fatalf("unmarshal base checkpoint result: err=%v count=%d", err, len(baseRes.Checkpoints))
	}
	sysCkptID := baseRes.Checkpoints[0].ID

	// 1. SIGKILL mid-checkpoint.
	cKill, err := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{
		Scope: "both", Kind: "auto", Mode: "consistent",
	}, "s064-sigkill-ckpt")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	d.stop(syscall.SIGKILL)
	d.start(t, context.Background())
	if _, err := d.cli.WaitJob(ctx, cKill.JobID, 50*time.Millisecond, nil); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Logf("checkpoint job post-SIGKILL status: %v", err)
	}
	assertVMSQLiteInvariants(t, ctx, dbPath, d.blobsDir, ownerID)

	// 2. SIGKILL mid-restore.
	rKill, err := d.cli.RestoreCheckpoint(ctx, sb.ID, sysCkptID, client.RestoreCheckpointRequest{Force: true}, "s064-sigkill-rst")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	d.stop(syscall.SIGKILL)
	d.start(t, context.Background())
	if j, err := d.cli.WaitJob(ctx, rKill.JobID, 50*time.Millisecond, nil); err != nil || j.Status != "completed" {
		t.Fatalf("post-SIGKILL restore recover: err=%v status=%s msg=%s", err, j.Status, j.ErrorMsg)
	}
	assertVMSQLiteInvariants(t, ctx, dbPath, d.blobsDir, ownerID)

	// 3. SIGKILL mid-evict.
	evDone := make(chan error, 1)
	go func() {
		_, eErr := d.cli.EvictSandbox(ctx, sb.ID, &client.EvictSandboxRequest{})
		evDone <- eErr
	}()
	time.Sleep(35 * time.Millisecond)
	d.stop(syscall.SIGKILL)
	if evErr := <-evDone; evErr != nil {
		t.Logf("evict post-SIGKILL: %v", evErr)
	}
	d.start(t, context.Background())
	assertVMSQLiteInvariants(t, ctx, dbPath, d.blobsDir, ownerID)

	sbCur, err := d.cli.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if sbCur.State != "cold" {
		if _, err := d.cli.EvictSandbox(ctx, sb.ID, &client.EvictSandboxRequest{}); err != nil {
			t.Fatalf("clean evict after evict-SIGKILL: %v", err)
		}
	}

	// 4. SIGKILL mid-hydrate (via StartSandbox on cold sandbox).
	stDone := make(chan error, 1)
	go func() {
		_, sErr := d.cli.StartSandbox(ctx, sb.ID)
		stDone <- sErr
	}()
	time.Sleep(40 * time.Millisecond)
	d.stop(syscall.SIGKILL)
	if stErr := <-stDone; stErr != nil {
		t.Logf("start/hydrate post-SIGKILL: %v", stErr)
	}
	d.start(t, context.Background())
	assertVMSQLiteInvariants(t, ctx, dbPath, d.blobsDir, ownerID)

	sbCur, err = d.cli.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	switch sbCur.State {
	case "running":
		if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
			t.Fatalf("stop sandbox after hydrate-SIGKILL: %v", err)
		}
	case "cold":
		if _, err := d.cli.HydrateSandbox(ctx, sb.ID); err != nil {
			t.Fatalf("hydrate after hydrate-SIGKILL: %v", err)
		}
	}

	// Verify data integrity after restore -> evict -> hydrate SIGKILL cycles.
	gotHome, err := os.ReadFile(homeFile)
	if err != nil {
		t.Fatalf("read home big file: %v", err)
	}
	gotSum := sha256.Sum256(gotHome)
	if hex.EncodeToString(gotSum[:]) != wantSHA {
		t.Fatalf("home file hash changed after crash recovery")
	}

	// 5. SIGKILL mid-clone + cleanup + GC.
	clResp, err := d.cli.CloneSandbox(ctx, sb.ID, client.CloneSandboxRequest{
		Name:         "crash-clone",
		CheckpointID: sysCkptID,
	}, "s064-sigkill-clone")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)
	d.stop(syscall.SIGKILL)
	d.start(t, context.Background())
	if clJob, wErr := d.cli.WaitJob(ctx, clResp.JobID, 50*time.Millisecond, nil); wErr == nil && clJob.Status == "completed" {
		// Clone succeeded; clean it up so AssertClean sees zero leaks at end.
		list, _ := d.cli.ListSandboxes(ctx, ownerID)
		for _, item := range list {
			if item.ID != sb.ID {
				_, _ = d.cli.DeleteSandbox(ctx, item.ID, true)
			}
		}
	}
	assertVMSQLiteInvariants(t, ctx, dbPath, d.blobsDir, ownerID)

	// Verify dry-run GC completes and preserves all checkpoints.
	if _, err := d.cli.RunGC(ctx, client.GCRequest{OwnerID: ownerID, DryRun: true}); err != nil {
		t.Fatalf("post-crash GC dry-run: %v", err)
	}
	assertVMSQLiteInvariants(t, ctx, dbPath, d.blobsDir, ownerID)

	if _, err := d.cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("purge sandbox: %v", err)
	}
	d.stop(syscall.SIGTERM)
}
