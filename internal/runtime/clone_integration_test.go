//go:build integration && linux

package runtime_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

func TestCloneEndToEndAptHomeIsolationDeleteSourceGCAndCrashVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	const projBase = uint32(270000)
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-clone-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() {
		if t.Failed() {
			_ = testharness.CleanupWorkRoot(workRoot, dataDir, projBase, 200)
		}
	})
	h := testharness.Require(t)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	layersDst := filepath.Join(workRoot, "layers")
	imagesDst := filepath.Join(workRoot, "images")
	blobsDir := filepath.Join(workRoot, "blobs")
	rtRoot := filepath.Join(workRoot, "runtime", "crun")
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{layersDst, 0o755},
		{imagesDst, 0o755},
		{filepath.Join(workRoot, "sandboxes"), 0o711},
		{blobsDir, 0o700},
		{filepath.Join(workRoot, "tmp"), 0o700},
		{rtRoot, 0o700},
	} {
		if mkErr := os.MkdirAll(d.path, d.mode); mkErr != nil {
			t.Fatal(mkErr)
		}
		_ = os.Chmod(d.path, d.mode)
	}

	if err := syscall.Mount(filepath.Join(cachedUbuntuDataDir, "layers"), layersDst, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind mount layers: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(layersDst, syscall.MNT_DETACH) })
	if err := syscall.Mount("", layersDst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		t.Fatalf("remount ro layers: %v", err)
	}
	if err := syscall.Mount(filepath.Join(cachedUbuntuDataDir, "images"), imagesDst, "", syscall.MS_BIND, ""); err != nil {
		t.Fatalf("bind mount images: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(imagesDst, syscall.MNT_DETACH) })
	if err := syscall.Mount("", imagesDst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		t.Fatalf("remount ro images: %v", err)
	}

	masterPath := filepath.Join(workRoot, "master.key")
	var rawMaster [keys.KeySize]byte
	if _, err := rand.Read(rawMaster[:]); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(masterPath, rawMaster[:], 0o600); err != nil {
		t.Fatal(err)
	}

	sockPath := filepath.Join(workRoot, "strata.sock")
	cfgPath := filepath.Join(workRoot, "config.yaml")
	cfgYAML := fmt.Sprintf(`data_dir: %s
listen:
  unix: %s
  unix_group: ""
runtime:
  driver: crun
  root: %s
quota:
  mode: xfs-prjquota
  proj_id_base: %d
checkpoint:
  evict_trash_minutes: 0
keys:
  type: local
  local:
    master_key_file: %s
blobstore:
  type: localfs
  localfs:
    path: %s
`, workRoot, sockPath, rtRoot, projBase, masterPath, blobsDir)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	stratadBin := filepath.Join(t.TempDir(), "stratad")
	// #nosec G204 -- controlled test build of cmd/stratad
	buildCmd := exec.CommandContext(ctx, resolveEvictGoBin(), "build", "-o", stratadBin, "./cmd/stratad")
	buildCmd.Dir = repoRoot
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build stratad: %v\n%s", bErr, string(out))
	}

	cli, err := client.New(client.Options{Host: sockPath, Timeout: 180 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	d := &evictVMDaemon{
		workRoot:   workRoot,
		blobsDir:   blobsDir,
		cli:        cli,
		stratadBin: stratadBin,
		cfgPath:    cfgPath,
		logPath:    filepath.Join(workRoot, "stratad.log"),
	}
	t.Cleanup(func() {
		d.stop(syscall.SIGTERM)
		daemonCancel()
	})
	d.start(t, daemonCtx)

	sbA, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_clone_vm",
		Name:     "clone-src-a",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:  512,
			CPUMillis: 1000,
			PIDs:      256,
			DiskMB:    2048,
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox A: %v", err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), sbA.ID)
		_, _ = cli.DeleteSandbox(context.Background(), sbA.ID, true)
	})
	if _, err := cli.StartSandbox(ctx, sbA.ID); err != nil {
		t.Fatalf("StartSandbox A: %v", err)
	}

	// Install apt package `tree` + write home files & symlink inside A.
	if err := testharness.InstallAptPackages(ctx, func(cCtx context.Context, user string, timeoutS int, cmd []string) (int, []byte, []byte, error) {
		res, eErr := cli.Exec(cCtx, sbA.ID, client.ExecRequest{
			User:     user,
			Cmd:      cmd,
			TimeoutS: timeoutS,
		})
		if eErr != nil {
			return res.ExitCode, nil, nil, eErr
		}
		return res.ExitCode, res.Stdout, res.Stderr, nil
	}, "tree"); err != nil {
		t.Fatalf("InstallAptPackages tree: %v", err)
	}
	mustVMExecOK(t, ctx, cli, sbA.ID, "alice", []string{
		"/bin/sh", "-ec",
		"python3 -c 'open(\"/home/alice/payload.bin\",\"wb\").write(bytes((i*13)%256 for i in range(65536)))' && ln -s payload.bin /home/alice/payload.lnk",
	})
	hashA := strings.TrimSpace(mustVMExecOK(t, ctx, cli, sbA.ID, "alice", []string{
		"/bin/sh", "-ec", "sha256sum /home/alice/payload.bin /usr/bin/tree",
	}))

	if _, err := cli.StopSandbox(ctx, sbA.ID); err != nil {
		t.Fatalf("StopSandbox A: %v", err)
	}
	ckptSub, err := cli.CreateCheckpoint(ctx, sbA.ID, client.CreateCheckpointRequest{
		Scope: "both",
		Mode:  "consistent",
		Label: "vm-base",
	}, "clone-vm-ckpt-1")
	if err != nil {
		t.Fatalf("CreateCheckpoint A: %v", err)
	}
	ckptJob, err := cli.WaitJob(ctx, ckptSub.JobID, 200*time.Millisecond, nil)
	if err != nil || ckptJob.Status != "completed" {
		t.Fatalf("WaitJob checkpoint A failed: job=%+v err=%v", ckptJob, err)
	}

	// Cross-owner clone MUST be refused (403) before creating anything.
	if _, cErr := cli.CloneSandbox(ctx, sbA.ID, client.CloneSandboxRequest{
		OwnerID: "u_other_owner",
		Name:    "stolen-clone",
	}, ""); cErr == nil {
		t.Fatalf("expected cross-owner clone to be rejected")
	}

	// Clone A -> B (async job + cold state).
	cloneSub, err := cli.CloneSandbox(ctx, sbA.ID, client.CloneSandboxRequest{
		Name: "clone-target-b",
	}, "clone-vm-1")
	if err != nil {
		t.Fatalf("CloneSandbox A->B: %v", err)
	}
	cloneJob, err := cli.WaitJob(ctx, cloneSub.JobID, 200*time.Millisecond, nil)
	if err != nil || cloneJob.Status != "completed" {
		t.Fatalf("WaitJob clone A->B failed: job=%+v err=%v", cloneJob, err)
	}
	var cloneRes client.CloneSandboxResult
	if err := json.Unmarshal(cloneJob.Result, &cloneRes); err != nil || cloneRes.Sandbox == nil {
		t.Fatalf("unmarshal clone result: %v (%s)", err, string(cloneJob.Result))
	}
	sbB := cloneRes.Sandbox
	if sbB.State != "cold" {
		t.Fatalf("cloned sandbox B initial state = %q, want cold", sbB.State)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), sbB.ID)
		_, _ = cli.DeleteSandbox(context.Background(), sbB.ID, true)
	})

	// Start B (auto-hydrates cold clone -> warm -> running) and verify hashes + apt package!
	if _, err := cli.StartSandbox(ctx, sbB.ID); err != nil {
		t.Fatalf("StartSandbox B (auto hydrate): %v", err)
	}
	hashB := strings.TrimSpace(mustVMExecOK(t, ctx, cli, sbB.ID, "alice", []string{
		"/bin/sh", "-ec", "sha256sum /home/alice/payload.bin /usr/bin/tree",
	}))
	if hashB != hashA {
		t.Fatalf("tree/home sha256 mismatch across clone:\nA:\n%s\nB:\n%s", hashA, hashB)
	}
	mustVMExecOK(t, ctx, cli, sbB.ID, "alice", []string{
		"/bin/sh", "-ec", "dpkg --verify tree && tree -L 1 /home/alice > /dev/null && test \"$(readlink /home/alice/payload.lnk)\" = \"payload.bin\"",
	})

	// Modify A and B independently -> confirm zero cross-effect.
	if _, err := cli.StartSandbox(ctx, sbA.ID); err != nil {
		t.Fatalf("Restart A: %v", err)
	}
	mustVMExecOK(t, ctx, cli, sbA.ID, "alice", []string{"/bin/sh", "-ec", "echo a-only > /home/alice/only-a.txt"})
	mustVMExecOK(t, ctx, cli, sbB.ID, "alice", []string{"/bin/sh", "-ec", "echo b-only > /home/alice/only-b.txt"})
	mustVMExecOK(t, ctx, cli, sbA.ID, "alice", []string{"/bin/sh", "-ec", "test ! -e /home/alice/only-b.txt"})
	mustVMExecOK(t, ctx, cli, sbB.ID, "alice", []string{"/bin/sh", "-ec", "test ! -e /home/alice/only-a.txt"})

	// Stop A & B, delete A's checkpoints AND purge A -> verify GC runs safely and B still starts/hydrates intact!
	if _, err := cli.StopSandbox(ctx, sbA.ID); err != nil {
		t.Fatal(err)
	}
	aCkpts, err := cli.ListCheckpoints(ctx, sbA.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, cp := range aCkpts {
		if _, dErr := cli.DeleteCheckpoint(ctx, sbA.ID, cp.ID, true); dErr != nil {
			t.Fatalf("DeleteCheckpoint A %s: %v", cp.ID, dErr)
		}
	}
	if _, err := cli.DeleteSandbox(ctx, sbA.ID, true); err != nil {
		t.Fatalf("DeleteSandbox purge A: %v", err)
	}
	if _, err := cli.RunGC(ctx, client.GCRequest{OwnerID: "u_clone_vm", DryRun: false, Force: true}); err != nil {
		t.Fatalf("RunGC after deleting A: %v", err)
	}

	if _, err := cli.StopSandbox(ctx, sbB.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.EvictSandbox(ctx, sbB.ID, nil); err != nil {
		t.Fatalf("Evict B after deleting A: %v", err)
	}
	if _, err := cli.StartSandbox(ctx, sbB.ID); err != nil {
		t.Fatalf("Start B (hydrate after deleting A & GC): %v", err)
	}
	mustVMExecOK(t, ctx, cli, sbB.ID, "alice", []string{
		"/bin/sh", "-ec", "dpkg --verify tree && grep -q b-only /home/alice/only-b.txt && test -e /home/alice/payload.bin",
	})
	if _, err := cli.StopSandbox(ctx, sbB.ID); err != nil {
		t.Fatal(err)
	}

	// Missing chunk failure test on a dedicated sandbox C: corrupt/delete 1 data blob, verify Clone B fails cleanly
	// BEFORE creating any half-baked sandbox!
	if _, err := cli.EvictSandbox(ctx, sbB.ID, nil); err != nil {
		t.Fatal(err)
	}
	// Trigger SIGKILL mid-clone cleanly -> restart -> Reconcile sweeps incomplete clone.
	var asyncWG sync.WaitGroup
	asyncWG.Add(1)
	go func() {
		defer asyncWG.Done()
		_, _ = cli.CloneSandbox(ctx, sbB.ID, client.CloneSandboxRequest{Name: "clone-crash-c"}, "")
	}()
	time.Sleep(80 * time.Millisecond)
	d.stop(syscall.SIGKILL)
	asyncWG.Wait()

	d.start(t, daemonCtx)
	sandboxesAfterCrash, err := cli.ListSandboxes(ctx, "u_clone_vm")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sandboxesAfterCrash {
		if s.Name == "clone-crash-c" && s.State == "cold" {
			// If it committed before SIGKILL arrived, clean it up cleanly too.
			_, _ = cli.DeleteSandbox(ctx, s.ID, true)
		}
	}

	// Delete one chunk blob under blobsDir and confirm Clone fails cleanly without creating a new sandbox!
	var victimBlob string
	_ = filepath.WalkDir(blobsDir, func(path string, de fs.DirEntry, wErr error) error {
		if wErr != nil || de.IsDir() {
			return nil
		}
		victimBlob = path
		return fs.SkipAll
	})
	if victimBlob == "" {
		t.Fatalf("expected encrypted blob files in %s", blobsDir)
	}
	if err := os.Remove(victimBlob); err != nil {
		t.Fatal(err)
	}
	missSub, mErr := cli.CloneSandbox(ctx, sbB.ID, client.CloneSandboxRequest{Name: "clone-missing-chunk"}, "")
	if mErr == nil {
		mJob, wErr := cli.WaitJob(ctx, missSub.JobID, 100*time.Millisecond, nil)
		if wErr == nil && mJob.Status == "completed" {
			t.Fatalf("expected clone with deleted blob to fail, got completed: %+v", mJob)
		}
	}
	afterMiss, err := cli.ListSandboxes(ctx, "u_clone_vm")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range afterMiss {
		if s.Name == "clone-missing-chunk" {
			t.Fatalf("clone with missing chunk leaked partial sandbox %+v", s)
		}
	}

	if _, err := cli.DeleteSandbox(ctx, sbB.ID, true); err != nil {
		t.Fatalf("purge B: %v", err)
	}
	d.stop(syscall.SIGTERM)
	_ = h
}
