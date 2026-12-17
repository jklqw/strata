//go:build integration && linux

package runtime_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

type evictVMDaemon struct {
	workRoot   string
	blobsDir   string
	cli        *client.Client
	stratadBin string
	cfgPath    string
	logPath    string

	mu         sync.Mutex
	activeProc *exec.Cmd
	activeWait chan struct{}
}

func resolveEvictGoBin() string {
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
		for _, pref := range []string{"itest-evict-", "itest-hooks-", "itest-clone-", "itest-s046-", "itest-s047-", "itest-s3a-", "itest-s036-", "itest-rt-", "itest-exec-stress-"} {
			_ = testharness.SweepStaleTestDirs(dataDir, pref, 0, 0)
		}
		testharness.ClearXFSProjectIDRange(dataDir, 215000, 200)
		testharness.ClearXFSProjectIDRange(dataDir, 220000, 200)
		testharness.ClearXFSProjectIDRange(dataDir, 230000, 200)
		testharness.ClearXFSProjectIDRange(dataDir, 240000, 4000)
		testharness.ClearXFSProjectIDRange(dataDir, 260000, 100)
		testharness.ClearXFSProjectIDRange(dataDir, 270000, 200)
	}
	os.Exit(m.Run())
}

func startEvictVMHarness(t *testing.T, ctx context.Context, trashMinutes int, projBase uint32) (*evictVMDaemon, *testharness.Harness) {
	t.Helper()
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
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-evict-*")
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
  evict_trash_minutes: %d
keys:
  type: local
  local:
    master_key_file: %s
blobstore:
  type: localfs
  localfs:
    path: %s
`, workRoot, sockPath, rtRoot, projBase, trashMinutes, masterPath, blobsDir)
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
	return d, h
}

func (d *evictVMDaemon) start(t *testing.T, ctx context.Context) {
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
	waitErr := make(chan error, 1)
	go func() {
		wErr := cmd.Wait()
		_ = logF.Close()
		waitErr <- wErr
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
		select {
		case wErr := <-waitErr:
			logRaw, _ := os.ReadFile(d.logPath)
			t.Fatalf("stratad exited prematurely (%v):\n%s", wErr, string(logRaw))
		default:
		}
		time.Sleep(50 * time.Millisecond)
	}
	logRaw, _ := os.ReadFile(d.logPath)
	t.Fatalf("timed out waiting for stratad /readyz:\n%s", string(logRaw))
}

func (d *evictVMDaemon) stop(sig syscall.Signal) {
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
	select {
	case <-waitCh:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
	}
}

func mustVMExecOK(t *testing.T, ctx context.Context, cli *client.Client, sbID, user string, cmd []string) string {
	t.Helper()
	res, err := cli.Exec(ctx, sbID, client.ExecRequest{
		User:     user,
		TimeoutS: 300,
		Cmd:      cmd,
	})
	if err != nil {
		t.Fatalf("exec %v failed: %v", cmd, err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("exec %v exited %d\nstdout=%s\nstderr=%s", cmd, res.ExitCode, res.Stdout, res.Stderr)
	}
	return string(res.Stdout)
}

func dfFreeBytes(t *testing.T, path string) uint64 {
	t.Helper()
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		t.Fatalf("statfs %s: %v", path, err)
	}
	return st.Bavail * uint64(st.Bsize) //nolint:gosec // filesystem block sizes positive
}

func findBlobFileByID(t *testing.T, root, id string) string {
	t.Helper()
	var found string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Base(p) == id && found == "" {
			found = p
		}
		return nil
	})
	if found == "" {
		t.Fatalf("blob %q not found under %s", id, root)
	}
	return found
}

func TestEvictHydrateAptQuotaTreeHashAndFailuresVM(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()

	d, _ := startEvictVMHarness(t, ctx, 0, 240000)

	sb, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_vmev1",
		Name:     "evict-e2e",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:      512,
			CPUMillis:     1000,
			PIDs:          512,
			DiskMB:        1024,
			NetEgressKBps: 50000,
		},
	})
	if err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanCancel()
		_, _ = d.cli.StopSandbox(cleanCtx, sb.ID)
		_, _ = d.cli.DeleteSandbox(cleanCtx, sb.ID, true)
	})

	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("start sandbox: %v", err)
	}

	// Install apt package jq and write deterministic files in /home/alice.
	if err := testharness.InstallAptPackages(ctx, func(eCtx context.Context, user string, timeoutS int, cmd []string) (int, []byte, []byte, error) {
		res, eErr := d.cli.Exec(eCtx, sb.ID, client.ExecRequest{User: user, TimeoutS: timeoutS, Cmd: cmd})
		return res.ExitCode, res.Stdout, res.Stderr, eErr
	}, "jq"); err != nil {
		t.Fatal(err)
	}
	workSHA := strings.TrimSpace(mustVMExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", `dd if=/dev/urandom of=/home/alice/work.bin bs=1M count=24 status=none && printf 'evict-persist\n' > /home/alice/notes.txt && sha256sum /home/alice/work.bin | awk '{print $1}'`,
	}))

	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("stop sandbox: %v", err)
	}

	// Record baseline TreeSummaryHash via checkpoint creation.
	sub, err := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "both", Label: "baseline"}, "vm-evict-base")
	if err != nil {
		t.Fatalf("create baseline checkpoint: %v", err)
	}
	jDone, err := d.cli.WaitJob(ctx, sub.JobID, 50*time.Millisecond, nil)
	if err != nil || jDone.Status != "completed" {
		t.Fatalf("baseline checkpoint failed: err=%v status=%s msg=%s", err, jDone.Status, jDone.ErrorMsg)
	}
	var cRes client.CreateCheckpointResult
	_ = json.Unmarshal(jDone.Result, &cRes)
	var sysHash, homeHash, targetBlobID string
	for _, c := range cRes.Checkpoints {
		switch c.Scope {
		case "system":
			sysHash = c.TreeSummaryHash
			targetBlobID = c.ManifestBlobID
		case "home":
			homeHash = c.TreeSummaryHash
		}
	}
	if sysHash == "" || homeHash == "" || targetBlobID == "" {
		t.Fatalf("missing tree summary hashes: sys=%q home=%q", sysHash, homeHash)
	}

	// Verify eviction is refused if a blob chunk is missing/corrupt while TakeCheckpoint=false.
	blobPath := findBlobFileByID(t, d.blobsDir, targetBlobID)
	origBlob, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(blobPath); err != nil {
		t.Fatal(err)
	}
	fFalse := false
	if _, err := d.cli.EvictSandbox(ctx, sb.ID, &client.EvictSandboxRequest{TakeCheckpoint: &fFalse}); err == nil {
		t.Fatal("expected evict refusal when a checkpoint blob is missing")
	}
	if err := os.WriteFile(blobPath, origBlob, 0o600); err != nil {
		t.Fatal(err)
	}

	// Measure free space on backing XFS filesystem before eviction, then evict (reclaiming upper+work+home).
	freeBefore := dfFreeBytes(t, d.workRoot)
	coldSB, err := d.cli.EvictSandbox(ctx, sb.ID, nil)
	if err != nil {
		t.Fatalf("evict sandbox: %v", err)
	}
	if coldSB.State != "cold" {
		t.Fatalf("state=%q, want cold", coldSB.State)
	}
	if coldSB.ProjIDSys != sb.ProjIDSys || coldSB.ProjIDHome != sb.ProjIDHome || coldSB.UsernsUIDBase != sb.UsernsUIDBase || coldSB.IPAddr != sb.IPAddr {
		t.Fatalf("expected quota/userns/ip preserved across evict: got %+v vs %+v", coldSB, sb)
	}
	sbDir := filepath.Join(d.workRoot, "sandboxes", sb.ID)
	for _, dir := range []string{"upper", "work", "home"} {
		if _, sErr := os.Stat(filepath.Join(sbDir, dir)); !os.IsNotExist(sErr) {
			t.Fatalf("expected %s removed after eviction with evict_trash_minutes=0, stat=%v", dir, sErr)
		}
	}
	freeAfter := dfFreeBytes(t, d.workRoot)
	if freeAfter <= freeBefore {
		t.Fatalf("expected df free bytes to increase after eviction: before=%d after=%d", freeBefore, freeAfter)
	}

	// Corrupt a blob chunk -> StartSandbox must fail hydration, remain cold, and keep zero partial local data.
	tampered := append([]byte(nil), origBlob...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(blobPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.cli.StartSandbox(ctx, sb.ID); err == nil {
		t.Fatal("expected StartSandbox auto-hydrate to fail on tampered blob")
	}
	afterFail, err := d.cli.GetSandbox(ctx, sb.ID)
	if err != nil || afterFail.State != "cold" {
		t.Fatalf("expected sandbox to remain cold after hydrate failure: %+v err=%v", afterFail, err)
	}

	// Restore chunk -> StartSandbox auto-hydrates and boots!
	if err := os.WriteFile(blobPath, origBlob, 0o600); err != nil {
		t.Fatal(err)
	}
	started, err := d.cli.StartSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatalf("start auto-hydrate after repair: %v", err)
	}
	if started.State != "running" {
		t.Fatalf("state=%q, want running", started.State)
	}
	if started.ProjIDSys != sb.ProjIDSys || started.ProjIDHome != sb.ProjIDHome {
		t.Fatalf("quota project IDs changed after hydrate: got %d/%d want %d/%d", started.ProjIDSys, started.ProjIDHome, sb.ProjIDSys, sb.ProjIDHome)
	}

	mustVMExecOK(t, ctx, d.cli, sb.ID, "root", []string{"sh", "-c", "jq --version >/dev/null && dpkg --verify jq"})
	gotHomeSHA := strings.TrimSpace(mustVMExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", "test \"$(cat /home/alice/notes.txt)\" = 'evict-persist' && sha256sum /home/alice/work.bin | awk '{print $1}'",
	}))
	if gotHomeSHA != workSHA {
		t.Fatalf("work.bin sha256=%q after hydrate, want %q", gotHomeSHA, workSHA)
	}

	// Re-verify TreeSummaryHash matches baseline on stopped sandbox.
	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	subVer, err := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "both", ForceRehash: true, Label: "verify"}, "vm-evict-verify")
	if err != nil {
		t.Fatal(err)
	}
	jVer, err := d.cli.WaitJob(ctx, subVer.JobID, 50*time.Millisecond, nil)
	if err != nil || jVer.Status != "completed" {
		t.Fatalf("verify checkpoint failed: %v %s", err, jVer.ErrorMsg)
	}
	var vRes client.CreateCheckpointResult
	_ = json.Unmarshal(jVer.Result, &vRes)
	for _, c := range vRes.Checkpoints {
		if c.Scope == "system" && c.TreeSummaryHash != sysHash {
			t.Fatalf("system TreeSummaryHash=%s != %s", c.TreeSummaryHash, sysHash)
		}
		if c.Scope == "home" && c.TreeSummaryHash != homeHash {
			t.Fatalf("home TreeSummaryHash=%s != %s", c.TreeSummaryHash, homeHash)
		}
	}

	// Concurrent Start vs Hydrate on cold sandbox serializes cleanly.
	if _, err := d.cli.EvictSandbox(ctx, sb.ID, nil); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = d.cli.StartSandbox(ctx, sb.ID) }()
	go func() { defer wg.Done(); _, _ = d.cli.HydrateSandbox(ctx, sb.ID) }()
	wg.Wait()

	finalSB, err := d.cli.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if finalSB.State != "running" && finalSB.State != "stopped" {
		t.Fatalf("unexpected state after concurrent start/hydrate: %q", finalSB.State)
	}

	_, _ = d.cli.StopSandbox(ctx, sb.ID)
	if _, err := d.cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("purge sandbox: %v", err)
	}
	d.stop(syscall.SIGTERM)
}

func TestEvictTrashWindowAndSIGKILLRecoveryVM(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	d, _ := startEvictVMHarness(t, ctx, 10, 241000)

	sb, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_vmkill",
		Name:     "evict-kill",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:      256,
			CPUMillis:     1000,
			PIDs:          256,
			DiskMB:        512,
			NetEgressKBps: 20000,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanCancel()
		_, _ = d.cli.StopSandbox(cleanCtx, sb.ID)
		_, _ = d.cli.DeleteSandbox(cleanCtx, sb.ID, true)
	})

	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	wantSHA := strings.TrimSpace(mustVMExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", "dd if=/dev/urandom of=/home/alice/crash.bin bs=1M count=64 status=none && sha256sum /home/alice/crash.bin | awk '{print $1}'",
	}))
	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}

	// Evict with evict_trash_minutes=10 -> verify trash directory kept on same FS.
	coldSB, err := d.cli.EvictSandbox(ctx, sb.ID, nil)
	if err != nil || coldSB.State != "cold" {
		t.Fatalf("evict failed: %+v err=%v", coldSB, err)
	}
	sbDir := filepath.Join(d.workRoot, "sandboxes", sb.ID)
	entries, err := os.ReadDir(sbDir)
	if err != nil {
		t.Fatal(err)
	}
	var trashFound bool
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".evict-trash-") {
			trashFound = true
		}
	}
	if !trashFound {
		t.Fatalf("expected .evict-trash-* rollback window directory in %s", sbDir)
	}

	// SIGKILL stratad mid-hydrate, restart, verify clean revert to cold with zero partial data, then start cleanly.
	var hydWG sync.WaitGroup
	hydWG.Add(1)
	go func() {
		defer hydWG.Done()
		_, _ = d.cli.HydrateSandbox(ctx, sb.ID)
	}()
	time.Sleep(150 * time.Millisecond)
	d.stop(syscall.SIGKILL)
	hydWG.Wait()

	d.start(t, ctx)
	afterHydKill, err := d.cli.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterHydKill.State != "cold" && afterHydKill.State != "stopped" {
		t.Fatalf("expected clean state (cold or stopped) after hydrate SIGKILL reconcile, got %q", afterHydKill.State)
	}

	// If hydrate finished before SIGKILL, evict again cleanly, then verify SIGKILL mid-evict invariant.
	if afterHydKill.State == "stopped" {
		if _, err := d.cli.EvictSandbox(ctx, sb.ID, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("start after hydrate kill recovery: %v", err)
	}
	gotSHA := strings.TrimSpace(mustVMExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", "sha256sum /home/alice/crash.bin | awk '{print $1}'",
	}))
	if gotSHA != wantSHA {
		t.Fatalf("crash.bin sha256=%q after recovery, want %q", gotSHA, wantSHA)
	}

	// Cleanly stop, mutate one file so Evict takes fresh checkpoints, SIGKILL mid-evict, restart, assert invariant.
	mustVMExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", "printf " + strconv.Quote("updated") + " > /home/alice/second.txt",
	})
	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	var evWG sync.WaitGroup
	evWG.Add(1)
	go func() {
		defer evWG.Done()
		_, _ = d.cli.EvictSandbox(ctx, sb.ID, nil)
	}()
	time.Sleep(150 * time.Millisecond)
	d.stop(syscall.SIGKILL)
	evWG.Wait()

	d.start(t, ctx)
	afterEvKill, err := d.cli.GetSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterEvKill.State != "stopped" && afterEvKill.State != "cold" {
		t.Fatalf("expected stopped or cold after evict SIGKILL reconcile, got %q", afterEvKill.State)
	}
	if afterEvKill.State == "cold" {
		ckpts, cErr := d.cli.ListCheckpoints(ctx, sb.ID, "")
		if cErr != nil || len(ckpts) < 2 {
			t.Fatalf("invariant violated: cold sandbox without verified checkpoints: len=%d err=%v", len(ckpts), cErr)
		}
	}
	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("start after evict SIGKILL recovery: %v", err)
	}
	gotSHA2 := strings.TrimSpace(mustVMExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", "sha256sum /home/alice/crash.bin | awk '{print $1}'",
	}))
	if gotSHA2 != wantSHA {
		t.Fatalf("crash.bin sha256=%q after evict SIGKILL recovery, want %q", gotSHA2, wantSHA)
	}

	_, _ = d.cli.StopSandbox(ctx, sb.ID)
	if _, err := d.cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("purge sandbox: %v", err)
	}
	d.stop(syscall.SIGTERM)
}

func TestEvictRaceWithConcurrentHomePutsVM(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root inside strata-dev VM")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	defer cancel()

	d, _ := startEvictVMHarness(t, ctx, 0, 242000)
	sb, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_evict_race",
		Name:     "evict-race-vm",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:      512,
			CPUMillis:     1000,
			PIDs:          256,
			DiskMB:        512,
			NetEgressKBps: 50000,
		},
	})
	if err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	t.Cleanup(func() {
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cleanCancel()
		_, _ = d.cli.StopSandbox(cleanCtx, sb.ID)
		_, _ = d.cli.DeleteSandbox(cleanCtx, sb.ID, true)
		d.stop(syscall.SIGTERM)
	})

	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("initial start: %v", err)
	}
	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("initial stop: %v", err)
	}

	var mu sync.Mutex
	acked := make(map[string]string)

	mkdirs := true
	for iter := range 3 {
		iterCtx, cancelHammer := context.WithCancel(ctx)
		var wg sync.WaitGroup
		wg.Add(1)
		go func(round int) {
			defer wg.Done()
			for seq := 0; iterCtx.Err() == nil && seq < 15; seq++ {
				rel := fmt.Sprintf("race/r%02d_%04d.txt", round, seq)
				body := fmt.Sprintf("vm-payload-%02d-%04d", round, seq)
				_, putErr := d.cli.PutHomeFile(iterCtx, sb.ID, rel, strings.NewReader(body), client.HomePutOptions{Mkdirs: &mkdirs})
				if putErr == nil {
					mu.Lock()
					acked[rel] = body
					mu.Unlock()
				} else if !errors.Is(putErr, context.Canceled) {
					var apiErr *client.APIError
					if !errors.As(putErr, &apiErr) || apiErr.StatusCode != 409 {
						t.Errorf("round %d seq %d unexpected PutHomeFile error: %v", round, seq, putErr)
					}
				}
				if round >= 2 {
					time.Sleep(100 * time.Millisecond)
				} else {
					time.Sleep(10 * time.Millisecond)
				}
			}
		}(iter)

		time.Sleep(time.Duration(iter%3+1) * 5 * time.Millisecond)
		evSB, evErr := d.cli.EvictSandbox(ctx, sb.ID, nil)
		cancelHammer()
		wg.Wait()

		gotSB, gErr := d.cli.GetSandbox(ctx, sb.ID)
		if gErr != nil {
			t.Fatalf("round %d GetSandbox: %v", iter, gErr)
		}
		if evErr != nil {
			if gotSB.State != "stopped" {
				t.Fatalf("round %d aborted Evict left state=%q, want stopped", iter, gotSB.State)
			}
		} else {
			if evSB.State != "cold" || gotSB.State != "cold" {
				t.Fatalf("round %d Evict succeeded but state=%q", iter, gotSB.State)
			}
			// Cold sandbox MUST refuse new Home PUTs with 409.
			if _, coldPutErr := d.cli.PutHomeFile(ctx, sb.ID, "after-cold.txt", strings.NewReader("nope"), client.HomePutOptions{}); coldPutErr == nil {
				t.Fatalf("round %d expected 409 PutHomeFile on cold sandbox", iter)
			}
			if _, hydErr := d.cli.HydrateSandbox(ctx, sb.ID); hydErr != nil {
				t.Fatalf("round %d HydrateSandbox: %v", iter, hydErr)
			}
		}

		// Verify via Home API GET that EVERY acknowledged write exists with exact content.
		mu.Lock()
		for rel, wantBody := range acked {
			var buf bytes.Buffer
			status, _, rErr := d.cli.GetHomeFile(ctx, sb.ID, rel, &buf, "", "")
			if rErr != nil || status != 200 || buf.String() != wantBody {
				mu.Unlock()
				t.Fatalf("round %d lost/corrupt write %s: status=%d got=%q err=%v", iter, rel, status, buf.String(), rErr)
			}
		}
		mu.Unlock()
	}

	// Clean final evict + auto-hydrate on start + verify every acked file survived.
	if _, err := d.cli.EvictSandbox(ctx, sb.ID, nil); err != nil {
		t.Fatalf("final EvictSandbox: %v", err)
	}
	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("final auto-hydrate StartSandbox: %v", err)
	}
	if len(acked) == 0 {
		t.Fatal("expected at least one acknowledged concurrent Home PUT")
	}
	for rel, wantBody := range acked {
		var buf bytes.Buffer
		status, _, rErr := d.cli.GetHomeFile(ctx, sb.ID, rel, &buf, "", "")
		if rErr != nil || status != 200 || buf.String() != wantBody {
			t.Fatalf("after auto-hydrate lost/corrupt write %s: status=%d got=%q err=%v", rel, status, buf.String(), rErr)
		}
	}
}
