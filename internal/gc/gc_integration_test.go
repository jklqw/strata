//go:build integration

package gc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/gc"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/usage"
)

func TestGCLocalFSEndToEndVM(t *testing.T) {
	testharness.Require(t)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	base := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	lfs, err := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lfs.Close() }()

	keyPath := filepath.Join(base, "master.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x71}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = kp.Close() }()

	bus := events.NewBus(db, 256)
	locks := gc.NewOwnerLocks()
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: db, Bus: bus, Workers: 2})
	if err != nil {
		t.Fatal(err)
	}

	sbs := &memSandboxes{sbs: make(map[string]*sandbox.Sandbox), dir: filepath.Join(base, "sandboxes")}
	sbDir := filepath.Join(sbs.dir, "sbx_gc_e2e")
	for _, sub := range []string{"upper", "work", "home", "etc", "logs", "rootfs"} {
		if err := os.MkdirAll(filepath.Join(sbDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	nowNs := time.Now().UTC().UnixNano()
	_, _ = db.DB().ExecContext(ctx, `INSERT INTO owners (id, next_uid, key_version, created_at, updated_at) VALUES ('u_gc_e2e', 10000, 1, ?, ?)`, nowNs, nowNs)
	_, _ = db.DB().ExecContext(ctx, `INSERT INTO sandboxes (id, owner_id, name, username, uid, image, toolchains_json, limits_json, idle_policy_json, checkpoint_policy_json, env_json, hooks_json, state, userns_uid_base, proj_id_sys, proj_id_home, ip_addr, keep_alive, last_checkpoint_id, created_at, updated_at) VALUES ('sbx_gc_e2e', 'u_gc_e2e', 'gcbox', 'alice', 10000, 'ubuntu-24.04@1.0.1', '[]', '{}', '{}', '{"keep_last_auto":5}', '{}', '{}', 'stopped', 0, 10000, 10001, '10.88.0.5', 0, '', ?, ?)`, nowNs, nowNs)
	sbs.sbs["sbx_gc_e2e"] = &sandbox.Sandbox{
		ID:               "sbx_gc_e2e",
		OwnerID:          "u_gc_e2e",
		Name:             "gcbox",
		Username:         "alice",
		UID:              10000,
		Image:            "ubuntu-24.04@1.0.1",
		Limits:           sandbox.Limits{DiskMB: 256},
		State:            sandbox.StateStopped,
		CheckpointPolicy: sandbox.DefaultCheckpointPolicy(),
	}

	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB:          db,
		BlobStore:   lfs,
		Keys:        kp,
		Sandboxes:   sbs,
		Images:      fakeImages{},
		OwnerLocker: locks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ckptSvc.Close() }()
	ckptSvc.RegisterJobHandlers(runner)

	restoreSvc, err := restore.NewService(restore.Options{
		DB:          db,
		BlobStore:   lfs,
		Keys:        kp,
		Sandboxes:   sbs,
		OwnerLocker: locks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}
	restoreSvc.RegisterJobHandlers(runner)

	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	now := time.Now().UTC()
	gcSvc, err := gc.NewService(gc.Options{
		DB:                       db,
		BlobStore:                lfs,
		OwnerLocks:               locks,
		Bus:                      bus,
		Grace:                    24 * time.Hour,
		MinReferencedFraction:    0.10,
		MinStoreForFractionBrake: 100,
		Now:                      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	usageSvc, err := usage.NewService(usage.Options{
		DB:        db,
		BlobStore: lfs,
		Sandboxes: sbs,
		Bus:       bus,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Checkpoint #1: 512 KiB unique file + shared file.
	_ = os.WriteFile(filepath.Join(sbDir, "home", "shared.bin"), bytes.Repeat([]byte{0x11}, 64*1024), 0o644)
	_ = os.WriteFile(filepath.Join(sbDir, "home", "old.bin"), bytes.Repeat([]byte{0x22}, 512*1024), 0o644)
	j1, err := ckptSvc.CreateAsync(ctx, "sbx_gc_e2e", checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	if err != nil {
		t.Fatal(err)
	}
	waitJobComplete(t, ctx, runner, j1.ID)
	var cr1 checkpoint.CreateResult
	j1Done, _ := runner.Get(ctx, j1.ID)
	_ = json.Unmarshal(j1Done.Result, &cr1)
	cp1 := cr1.Checkpoints[0]

	// Checkpoint #2: replace old.bin with new.bin -> shares shared.bin!
	_ = os.Remove(filepath.Join(sbDir, "home", "old.bin"))
	_ = os.WriteFile(filepath.Join(sbDir, "home", "new.bin"), bytes.Repeat([]byte{0x33}, 128*1024), 0o644)
	j2, err := ckptSvc.CreateAsync(ctx, "sbx_gc_e2e", checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	if err != nil {
		t.Fatal(err)
	}
	waitJobComplete(t, ctx, runner, j2.ID)
	var cr2 checkpoint.CreateResult
	j2Done, _ := runner.Get(ctx, j2.ID)
	_ = json.Unmarshal(j2Done.Result, &cr2)
	cp2 := cr2.Checkpoints[0]

	// Delete cp1 metadata, check usage before GC, then run GC pass 1 + advance 25h + pass 2.
	if err := ckptSvc.DeleteCheckpoint(ctx, "sbx_gc_e2e", cp1.ID, checkpoint.DeleteOptions{Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	uBefore, err := usageSvc.Owner(ctx, "u_gc_e2e")
	if err != nil {
		t.Fatal(err)
	}
	if uBefore.CheckpointsUnreferencedBytes == 0 || uBefore.BlobStoreUsageBytes == 0 {
		t.Fatalf("expected unreferenced bytes before GC, got %+v", uBefore)
	}

	rep1, err := gcSvc.Run(ctx, gc.RunRequest{OwnerID: "u_gc_e2e"})
	if err != nil || rep1.TotalDeleted != 0 {
		t.Fatalf("expected pass 1 tombstone only, got rep=%+v err=%v", rep1, err)
	}
	now = now.Add(25 * time.Hour)
	rep2, err := gcSvc.Run(ctx, gc.RunRequest{OwnerID: "u_gc_e2e"})
	if err != nil || rep2.TotalDeleted == 0 || rep2.TotalFreedBytes == 0 {
		t.Fatalf("expected pass 2 to reclaim cp1-only localfs blobs, got rep=%+v err=%v", rep2, err)
	}

	uAfter, err := usageSvc.Owner(ctx, "u_gc_e2e")
	if err != nil {
		t.Fatal(err)
	}
	if uAfter.BlobStoreUsageBytes >= uBefore.BlobStoreUsageBytes || uAfter.CheckpointsUnreferencedBytes != 0 {
		t.Fatalf("expected BlobStore usage drop and 0 unreferenced bytes after GC, before=%+v after=%+v", uBefore, uAfter)
	}

	// cp2 MUST still restore cleanly after GC!
	_ = os.Remove(filepath.Join(sbDir, "home", "new.bin"))
	rj, err := restoreSvc.RestoreAsync(ctx, "sbx_gc_e2e", cp2.ID, restore.Request{}, "")
	if err != nil {
		t.Fatal(err)
	}
	waitJobComplete(t, ctx, runner, rj.ID)
	if got, err := os.ReadFile(filepath.Join(sbDir, "home", "new.bin")); err != nil || len(got) != 128*1024 {
		t.Fatalf("cp2 restore after GC failed: len=%d err=%v", len(got), err)
	}
}

func waitJobComplete(t *testing.T, ctx context.Context, r *jobs.Runner, jobID string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		j, err := r.Get(ctx, jobID)
		if err == nil && (j.Status == jobs.StatusCompleted || j.Status == jobs.StatusFailed || j.Status == jobs.StatusCanceled) {
			if j.Status != jobs.StatusCompleted {
				t.Fatalf("job %s ended with %s: %s", jobID, j.Status, j.ErrorMsg)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for job %s", jobID)
}
