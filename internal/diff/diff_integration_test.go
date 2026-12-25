//go:build integration && linux

package diff_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

var diffProjIDCounter atomic.Uint32

func TestMain(m *testing.M) {
	if os.Getenv("STRATA_ITEST") == "1" && os.Geteuid() == 0 {
		dataDir := os.Getenv("STRATA_DATA_DIR")
		if dataDir == "" {
			dataDir = "/var/lib/strata"
		}
		_ = testharness.SweepStaleTestDirs(dataDir, "itest-diff-", 280000, 2000)
	}
	os.Exit(m.Run())
}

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

type vmDaemon struct {
	workRoot   string
	cli        *client.Client
	stratadBin string
	cfgPath    string
	logPath    string

	mu         sync.Mutex
	activeProc *exec.Cmd
	activeWait chan struct{}
}

func startVMHarness(t *testing.T, ctx context.Context) *vmDaemon {
	t.Helper()
	if os.Getenv("STRATA_ITEST") != "1" {
		t.Skip("set STRATA_ITEST=1 to run VM integration tests")
	}
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}

	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-diff-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	projBase := 280000 + diffProjIDCounter.Add(100)
	t.Cleanup(func() {
		if t.Failed() {
			_ = testharness.CleanupWorkRoot(workRoot, dataDir, projBase, 100)
		}
	})
	testharness.Require(t)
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
	buildCmd := exec.CommandContext(ctx, resolveGoBinary(), "build", "-o", stratadBin, "./cmd/stratad")
	buildCmd.Dir = repoRoot
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build stratad: %v\n%s", bErr, string(out))
	}

	cli, err := client.New(client.Options{Host: sockPath, Timeout: 60 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	d := &vmDaemon{
		workRoot:   workRoot,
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
	return d
}

func (d *vmDaemon) start(t *testing.T, ctx context.Context) {
	t.Helper()
	logF, err := os.OpenFile(d.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G204 -- controlled test build of cmd/stratad
	cmd := exec.CommandContext(ctx, d.stratadBin, "-config", d.cfgPath)
	cmd.Stdout = logF
	cmd.Stderr = logF
	if sErr := cmd.Start(); sErr != nil {
		_ = logF.Close()
		t.Fatalf("start stratad: %v", sErr)
	}
	waitCh := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		_ = logF.Close()
		close(waitCh)
	}()
	d.mu.Lock()
	d.activeProc = cmd
	d.activeWait = waitCh
	d.mu.Unlock()

	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		if _, rErr := d.cli.Readyz(ctx); rErr == nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	logRaw, _ := os.ReadFile(d.logPath)
	t.Fatalf("timed out waiting for stratad /readyz:\n%s", string(logRaw))
}

func (d *vmDaemon) stop(sig syscall.Signal) {
	d.mu.Lock()
	cmd := d.activeProc
	waitCh := d.activeWait
	d.activeProc = nil
	d.activeWait = nil
	d.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(sig)
	if waitCh != nil {
		select {
		case <-waitCh:
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-waitCh
		}
	}
}

func TestDiffLiveCheckpointAndColdInVM(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()

	d := startVMHarness(t, ctx)

	sb, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_diff_vm",
		Name:     "diff-vm-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:       1024,
			CPUMillis:      1000,
			CPUBurstMillis: 2000,
			PIDs:           256,
			DiskMB:         2048,
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		cCtx, cCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cCancel()
		_, _ = d.cli.StopSandbox(cCtx, sb.ID)
		_, _ = d.cli.DeleteSandbox(cCtx, sb.ID, true)
	})

	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}

	if err := testharness.InstallAptPackages(ctx, func(eCtx context.Context, user string, timeoutS int, cmd []string) (int, []byte, []byte, error) {
		res, eErr := d.cli.Exec(eCtx, sb.ID, client.ExecRequest{User: user, TimeoutS: timeoutS, Cmd: cmd})
		if eErr != nil {
			return -1, nil, nil, eErr
		}
		return res.ExitCode, res.Stdout, res.Stderr, nil
	}, "tree"); err != nil {
		t.Fatalf("InstallAptPackages(tree): %v", err)
	}

	// Mutate base file (delete /etc/inputrc), replace a base directory with an opaque dir (/etc/skel),
	// and populate /home/alice files.
	mutCmd := []string{
		"/bin/sh", "-c",
		`test -e /etc/inputrc && test -e /etc/skel/.profile && rm -f /etc/inputrc && rm -rf /etc/skel && mkdir -p /etc/skel && printf 'opaque-new\n' > /etc/skel/newrc && printf 'alpha\n' > /home/alice/keep.txt && printf 'beta-v1\n' > /home/alice/edit.txt && printf 'bye\n' > /home/alice/drop.txt && chown -R alice:alice /home/alice`,
	}
	res, err := d.cli.Exec(ctx, sb.ID, client.ExecRequest{User: "root", Cmd: mutCmd, TimeoutS: 30})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("mutate command failed: err=%v exit=%d stderr=%s", err, res.ExitCode, string(res.Stderr))
	}

	// 1. Live diff while running must succeed and report best-effort (Consistent=false).
	liveRunDiff, err := d.cli.DiffSandbox(ctx, sb.ID, client.DiffRequest{
		Kind:    "system",
		Against: "base",
		To:      "now",
		Limit:   2000,
	})
	if err != nil {
		t.Fatalf("live running diff failed: %v", err)
	}
	if liveRunDiff.Consistent {
		t.Fatalf("expected Consistent=false while sandbox is running")
	}

	// Stop sandbox for consistent diff & checkpoints.
	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}

	sysVsBase, err := d.cli.DiffSandbox(ctx, sb.ID, client.DiffRequest{
		Kind:     "system",
		Against:  "base",
		To:       "now",
		Limit:    2000,
		HasLimit: true,
	})
	if err != nil {
		t.Fatalf("stopped system diff vs base failed: %v", err)
	}
	byPath := make(map[string]client.DiffEntry, len(sysVsBase.Items))
	for _, it := range sysVsBase.Items {
		byPath[it.Path] = it
	}
	if got := byPath["usr/bin/tree"].Change; got != "added" {
		t.Fatalf("expected usr/bin/tree added, got %q (%+v)", got, byPath["usr/bin/tree"])
	}
	if got := byPath["etc/inputrc"].Change; got != "deleted" {
		t.Fatalf("expected etc/inputrc deleted, got %q", got)
	}
	if got := byPath["etc/skel"].Change; got != "modified" {
		t.Fatalf("expected opaque etc/skel modified, got %q (%+v)", got, byPath["etc/skel"])
	}
	if got := byPath["etc/skel/newrc"].Change; got != "added" {
		t.Fatalf("expected etc/skel/newrc added, got %q", got)
	}
	if got := byPath["etc/skel/.profile"].Change; got != "deleted" {
		t.Fatalf("expected old base etc/skel/.profile deleted under opaque etc/skel, got %q", got)
	}

	// Create checkpoint C1 (system + home).
	cpJobResp, err := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "both", Mode: "consistent"}, "")
	if err != nil {
		t.Fatalf("CreateCheckpoint: %v", err)
	}
	if _, err := d.cli.WaitJob(ctx, cpJobResp.JobID, 200*time.Millisecond, nil); err != nil {
		t.Fatalf("WaitJob checkpoint: %v", err)
	}
	cps, err := d.cli.ListCheckpoints(ctx, sb.ID, "")
	if err != nil || len(cps) < 2 {
		t.Fatalf("ListCheckpoints: %v len=%d", err, len(cps))
	}
	var sysCP, homeCP string
	for _, cp := range cps {
		switch cp.Scope {
		case "system":
			sysCP = cp.ID
		case "home":
			homeCP = cp.ID
		}
	}

	// Verify system diff vs base to=checkpoint:<sysCP> matches stopped live diff summary.
	sysCpVsBase, err := d.cli.DiffSandbox(ctx, sb.ID, client.DiffRequest{
		Kind:     "system",
		Against:  "base",
		To:       "checkpoint:" + sysCP,
		Limit:    2000,
		HasLimit: true,
	})
	if err != nil {
		t.Fatalf("system diff base->checkpoint failed: %v", err)
	}
	if sysCpVsBase.Summary.TotalChanges == 0 || sysCpVsBase.Summary.AddedCount != sysVsBase.Summary.AddedCount || sysCpVsBase.Summary.DeletedCount != sysVsBase.Summary.DeletedCount {
		t.Fatalf("checkpoint vs live base-diff mismatch: cp=%+v live=%+v", sysCpVsBase.Summary, sysVsBase.Summary)
	}

	// Re-diff home checkpoint:<homeCP> -> now with no edits: must use snapshot_file_index (IndexHits > 0) and report 0 changes.
	homeNoop, err := d.cli.DiffSandbox(ctx, sb.ID, client.DiffRequest{
		Kind:     "home",
		Against:  "checkpoint:" + homeCP,
		To:       "now",
		Limit:    200,
		HasLimit: true,
	})
	if err != nil {
		t.Fatalf("home diff vs checkpoint failed: %v", err)
	}
	if homeNoop.Summary.TotalChanges != 0 || homeNoop.IndexHits == 0 {
		t.Fatalf("expected 0 changes and >0 IndexHits on unchanged home, got changes=%d hits=%d", homeNoop.Summary.TotalChanges, homeNoop.IndexHits)
	}

	// Start sandbox and apply home mutations: touch keep.txt (metadata), modify edit.txt, remove drop.txt, add fresh.txt.
	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StartSandbox 2: %v", err)
	}
	homeMut := []string{
		"/bin/sh", "-c",
		`chmod 0600 /home/alice/keep.txt && printf 'beta-v2-changed\n' > /home/alice/edit.txt && rm -f /home/alice/drop.txt && printf 'added-new\n' > /home/alice/fresh.txt && chown alice:alice /home/alice/fresh.txt`,
	}
	if mRes, mErr := d.cli.Exec(ctx, sb.ID, client.ExecRequest{User: "root", Cmd: homeMut, TimeoutS: 20}); mErr != nil || mRes.ExitCode != 0 {
		t.Fatalf("home mutate failed: err=%v exit=%d", mErr, mRes.ExitCode)
	}
	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StopSandbox 2: %v", err)
	}

	homeAfter, err := d.cli.DiffSandbox(ctx, sb.ID, client.DiffRequest{
		Kind:     "home",
		Against:  "checkpoint:" + homeCP,
		To:       "now",
		Limit:    200,
		HasLimit: true,
	})
	if err != nil {
		t.Fatalf("home diff after edit: %v", err)
	}
	hMap := make(map[string]string)
	for _, it := range homeAfter.Items {
		hMap[it.Path] = it.Change
	}
	if hMap["keep.txt"] != "metadata" || hMap["edit.txt"] != "modified" || hMap["drop.txt"] != "deleted" || hMap["fresh.txt"] != "added" {
		t.Fatalf("unexpected home diff classification: %+v", hMap)
	}

	// Evict to cold -> diff to=now must return 409, while diff to=checkpoint:<sysCP> succeeds without hydrating.
	if _, err := d.cli.EvictSandbox(ctx, sb.ID, nil); err != nil {
		t.Fatalf("EvictSandbox: %v", err)
	}
	var apiErr *client.APIError
	if _, err := d.cli.DiffSandbox(ctx, sb.ID, client.DiffRequest{Kind: "system", Against: "base", To: "now"}); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 diffing to=now on cold sandbox, got %v", err)
	}
	coldDiff, err := d.cli.DiffSandbox(ctx, sb.ID, client.DiffRequest{Kind: "system", Against: "base", To: "checkpoint:" + sysCP, HasLimit: true, Limit: 20})
	if err != nil || coldDiff.Summary.TotalChanges == 0 {
		t.Fatalf("expected cold diff to=checkpoint to succeed, got err=%v total=%d", err, coldDiff.Summary.TotalChanges)
	}

	if _, err := d.cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("DeleteSandbox: %v", err)
	}
	_ = strings.Contains
}
