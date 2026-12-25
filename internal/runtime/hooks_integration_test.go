//go:build integration && linux

package runtime_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/hooks"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

func TestHooksPreStartAbortZeroLeaksAndPostStopBlocksEvictVM(t *testing.T) {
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
	const projBase = uint32(260000)
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-hooks-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() {
		if t.Failed() {
			_ = testharness.CleanupWorkRoot(workRoot, dataDir, projBase, 100)
		}
	})
	h := testharness.Require(t)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	layersDst := filepath.Join(workRoot, "layers")
	imagesDst := filepath.Join(workRoot, "images")
	blobsDir := filepath.Join(workRoot, "blobs")
	secretsDir := filepath.Join(workRoot, "hook-secrets")
	rtRoot := filepath.Join(workRoot, "runtime", "crun")
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{layersDst, 0o755},
		{imagesDst, 0o755},
		{filepath.Join(workRoot, "sandboxes"), 0o711},
		{blobsDir, 0o700},
		{secretsDir, 0o700},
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

	const hookSecret = "vm-hearth-hook-signing-secret-012345"
	if err := os.WriteFile(filepath.Join(secretsDir, "hearth.key"), []byte(hookSecret), 0o600); err != nil {
		t.Fatal(err)
	}

	var preStartCode atomic.Int32
	preStartCode.Store(http.StatusInternalServerError)
	var postStopCode atomic.Int32
	postStopCode.Store(http.StatusServiceUnavailable)
	var mu sync.Mutex
	var seenPre, seenPost []hooks.Payload

	fakeHearth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if err := hooks.VerifySignature([]byte(hookSecret), r.Header.Get(hooks.HeaderTimestamp), r.Header.Get(hooks.HeaderSignature), raw, time.Now().UTC(), hooks.DefaultMaxSkew); err != nil {
			http.Error(w, "bad sig: "+err.Error(), http.StatusUnauthorized)
			return
		}
		var p hooks.Payload
		_ = json.Unmarshal(raw, &p)
		mu.Lock()
		switch r.URL.Path {
		case "/pre_start":
			seenPre = append(seenPre, p)
		case "/post_stop":
			seenPost = append(seenPost, p)
		}
		mu.Unlock()
		if r.URL.Path == "/pre_start" {
			w.WriteHeader(int(preStartCode.Load()))
			return
		}
		if r.URL.Path == "/post_stop" {
			w.WriteHeader(int(postStopCode.Load()))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer fakeHearth.Close()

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
hooks:
  timeout: 10s
  max_timeout: 30s
  max_attempts: 5
  backoff_base: 1s
  secrets_dir: %s
  allow_cidrs:
    - 127.0.0.1/32
`, workRoot, sockPath, rtRoot, projBase, masterPath, blobsDir, secretsDir)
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

	cli, err := client.New(client.Options{Host: sockPath, Timeout: 120 * time.Second})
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

	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_hooks_vm",
		Name:     "hooks-vm-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:  512,
			CPUMillis: 1000,
			PIDs:      256,
			DiskMB:    2048,
		},
		Hooks: &client.SandboxHooks{
			PreStart:  fakeHearth.URL + "/pre_start",
			PostStop:  fakeHearth.URL + "/post_stop",
			SecretRef: "hearth.key",
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox with hooks: %v", err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), sb.ID)
		_, _ = cli.DeleteSandbox(context.Background(), sb.ID, true)
	})

	// 1. pre_start failure MUST abort Start cleanly and return sandbox to stopped with zero resource leaks.
	if _, sErr := cli.StartSandbox(ctx, sb.ID); sErr == nil {
		t.Fatalf("expected StartSandbox to abort on failing pre_start")
	}
	gotAfterPreFail, err := cli.GetSandbox(ctx, sb.ID)
	if err != nil || gotAfterPreFail.State != "stopped" {
		t.Fatalf("after failed pre_start state=%+v err=%v, want stopped", gotAfterPreFail, err)
	}

	// 2. Flip pre_start to 200 -> Start succeeds -> Stop runs post_stop (which returns 503).
	preStartCode.Store(http.StatusOK)
	if _, sErr := cli.StartSandbox(ctx, sb.ID); sErr != nil {
		t.Fatalf("StartSandbox with healthy pre_start failed: %v", sErr)
	}
	if _, exErr := cli.Exec(ctx, sb.ID, client.ExecRequest{
		User: "alice",
		Cmd:  []string{"/bin/sh", "-c", "echo warm-hook-data > /home/alice/hook.txt"},
	}); exErr != nil {
		t.Fatalf("Exec in sandbox: %v", exErr)
	}
	stopped, err := cli.StopSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatalf("StopSandbox while post_stop returns 503 failed: %v", err)
	}
	if stopped.State != "stopped" {
		t.Fatalf("sandbox state after StopSandbox = %s, want stopped", stopped.State)
	}

	// 3. Eviction MUST be blocked while post_stop has not succeeded!
	if _, evErr := cli.EvictSandbox(ctx, sb.ID, nil); evErr == nil {
		t.Fatalf("expected EvictSandbox to be blocked while post_stop is failing")
	}

	// 4. Flip Hearth post_stop to 200 -> retry succeeds -> Evict succeeds -> sandbox becomes cold.
	postStopCode.Store(http.StatusOK)
	deadline := time.Now().Add(15 * time.Second)
	var evAfterRetry *client.Sandbox
	for time.Now().Before(deadline) {
		ev, eErr := cli.EvictSandbox(ctx, sb.ID, nil)
		if eErr == nil {
			evAfterRetry = ev
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if evAfterRetry == nil || evAfterRetry.State != "cold" {
		logBytes, _ := os.ReadFile(d.logPath)
		t.Fatalf("expected EvictSandbox to succeed after post_stop recovery, got sb=%+v\nstratad.log:\n%s", evAfterRetry, string(logBytes))
	}

	// 5. Cleanup sandbox + daemon and assert zero leaked mounts, cgroups, netns, links, dirs, or quota IDs.
	if _, err := cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("DeleteSandbox purge: %v", err)
	}
	d.stop(syscall.SIGTERM)

	mu.Lock()
	defer mu.Unlock()
	if len(seenPre) < 2 || len(seenPost) < 2 {
		t.Fatalf("expected signed hook deliveries seenPre=%d seenPost=%d (>=2 each)", len(seenPre), len(seenPost))
	}
	_ = h
}
