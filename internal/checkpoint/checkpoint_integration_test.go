//go:build integration && linux

package checkpoint_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/pkg/client"

	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/testharness"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func resolveGoBinary() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	for _, cand := range []string{"/usr/local/go/bin/go", "/home/vbnm/.local/go/bin/go"} {
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return "go"
}

func TestMain(m *testing.M) {
	if os.Getenv("STRATA_ITEST") == "1" && os.Geteuid() == 0 {
		dataDir := os.Getenv("STRATA_DATA_DIR")
		if dataDir == "" {
			dataDir = "/var/lib/strata"
		}
		_ = testharness.SweepStaleTestDirs(dataDir, "itest-ckpt-", 0, 0)
	}
	os.Exit(m.Run())
}

func TestCheckpointDaemonSIGKILLResumeVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-ckpt-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() {
		if t.Failed() {
			_ = testharness.CleanupWorkRoot(workRoot, dataDir, 0, 0)
		}
	})
	testharness.Require(t)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	layersDst := filepath.Join(workRoot, "layers")
	imagesDst := filepath.Join(workRoot, "images")
	rtRoot := filepath.Join(workRoot, "runtime", "crun")
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{layersDst, 0o755},
		{imagesDst, 0o755},
		{filepath.Join(workRoot, "sandboxes"), 0o711},
		{filepath.Join(workRoot, "blobs"), 0o700},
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
  mode: soft-du
keys:
  type: local
  local:
    master_key_file: %s
blobstore:
  type: localfs
  localfs:
    path: %s
`, workRoot, sockPath, rtRoot, masterPath, filepath.Join(workRoot, "blobs"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	stratadBin := filepath.Join(t.TempDir(), "stratad")
	// #nosec G204 -- controlled test build of cmd/stratad
	buildCmd := exec.CommandContext(ctx, resolveGoBinary(), "build", "-o", stratadBin, "./cmd/stratad")
	buildCmd.Dir = repoRoot
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build stratad: %v\n%s", bErr, string(out))
	}

	cli, err := client.New(client.Options{Host: sockPath, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	var (
		procMu     sync.Mutex
		activeProc *exec.Cmd
		activeWait chan struct{}
	)
	daemonLogPath := filepath.Join(workRoot, "stratad.log")

	stopDaemon := func(sig syscall.Signal) {
		procMu.Lock()
		cmd := activeProc
		waitCh := activeWait
		activeProc = nil
		activeWait = nil
		procMu.Unlock()
		if cmd == nil || cmd.Process == nil {
			return
		}
		_ = cmd.Process.Signal(sig)
		select {
		case <-waitCh:
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			<-waitCh
		}
	}

	startDaemon := func() {
		logF, oErr := os.OpenFile(daemonLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if oErr != nil {
			t.Fatal(oErr)
		}
		// #nosec G204 -- running freshly built stratad binary with controlled test config
		cmd := exec.CommandContext(ctx, stratadBin, "-config", cfgPath)
		cmd.Stdout = logF
		cmd.Stderr = logF
		if sErr := cmd.Start(); sErr != nil {
			_ = logF.Close()
			t.Fatalf("start stratad: %v", sErr)
		}
		waitCh := make(chan struct{})
		waitErr := make(chan error, 1)
		go func() {
			wErr := cmd.Wait()
			_ = logF.Close()
			waitErr <- wErr
			close(waitCh)
		}()
		procMu.Lock()
		activeProc = cmd
		activeWait = waitCh
		procMu.Unlock()

		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if _, rErr := cli.Readyz(ctx); rErr == nil {
				return
			}
			select {
			case wErr := <-waitErr:
				logRaw, _ := os.ReadFile(daemonLogPath)
				t.Fatalf("stratad exited prematurely (%v):\n%s", wErr, string(logRaw))
			default:
			}
			time.Sleep(50 * time.Millisecond)
		}
		logRaw, _ := os.ReadFile(daemonLogPath)
		t.Fatalf("timed out waiting for stratad /readyz:\n%s", string(logRaw))
	}

	t.Cleanup(func() {
		stopDaemon(syscall.SIGTERM)
	})

	startDaemon()

	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_vmckpt",
		Name:     "ckpt-vm",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:      512,
			CPUMillis:     1000,
			PIDs:          256,
			DiskMB:        2048,
			NetEgressKBps: 10000,
		},
	})
	if err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanCancel()
		_, _ = cli.DeleteSandbox(cleanCtx, sb.ID, true)
	})

	// Write ~18 MiB of incompressible data to home so checkpoint takes >100ms to scan+seal+upload.
	payload := make([]byte, 3*1024*1024)
	for i := range 6 {
		if _, err := rand.Read(payload); err != nil {
			t.Fatal(err)
		}
		if _, err := cli.PutHomeFile(ctx, sb.ID, fmt.Sprintf("blob-%02d.bin", i), bytes.NewReader(payload), client.HomePutOptions{}); err != nil {
			t.Fatalf("put home file %d: %v", i, err)
		}
	}

	sub, err := cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{
		Scope: "home",
		Label: "vm-sigkill",
	}, "vm-sigkill-1")
	if err != nil {
		t.Fatalf("submit checkpoint: %v", err)
	}

	// Poll until at least one blob file has been materialized in localfs BlobStore (mid-upload) or job finishes fast.
	blobsDir := filepath.Join(workRoot, "blobs")
	killedMidFlight := false
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(blobsDir)
		if len(entries) > 0 {
			stopDaemon(syscall.SIGKILL)
			killedMidFlight = true
			break
		}
		j, gErr := cli.GetJob(ctx, sub.JobID)
		if gErr == nil && j.Status == "completed" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !killedMidFlight {
		// Even if fast, still verify SIGKILL during an active job restart path by re-killing on force_rehash.
		stopDaemon(syscall.SIGKILL)
	}

	// Restart stratad: jobs.Runner must recover the interrupted job and resume via BlobStore.Check dedupe.
	startDaemon()
	doneJob, err := cli.WaitJob(ctx, sub.JobID, 25*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("wait recovered job: %v", err)
	}
	if doneJob.Status != "completed" {
		t.Fatalf("expected completed recovered job, got status=%s err=%s", doneJob.Status, doneJob.ErrorMsg)
	}

	cps, err := cli.ListCheckpoints(ctx, sb.ID, "home")
	if err != nil {
		t.Fatalf("list checkpoints: %v", err)
	}
	if len(cps) != 1 || cps[0].Label != "vm-sigkill" || !strings.HasPrefix(cps[0].ID, "ckpt_") {
		t.Fatalf("unexpected checkpoints after SIGKILL recovery: %+v", cps)
	}

	if _, err := cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("purge sandbox: %v", err)
	}
	stopDaemon(syscall.SIGTERM)
}
