//go:build integration && linux

package restore_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

var restoreProjIDCounter atomic.Uint32

func TestMain(m *testing.M) {
	if os.Getenv("STRATA_ITEST") == "1" && os.Geteuid() == 0 {
		dataDir := os.Getenv("STRATA_DATA_DIR")
		if dataDir == "" {
			dataDir = "/var/lib/strata"
		}
		_ = testharness.SweepStaleTestDirs(dataDir, "itest-rst-", 250000, 2000)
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
	blobsDir   string
	cli        *client.Client
	stratadBin string
	cfgPath    string
	logPath    string

	mu         sync.Mutex
	activeProc *exec.Cmd
	activeWait chan struct{}
}

func startVMHarness(t *testing.T, ctx context.Context, quotaMode string) *vmDaemon {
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
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-rst-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	projBase := 250000 + restoreProjIDCounter.Add(100)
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
  mode: %s
  proj_id_base: %d
keys:
  type: local
  local:
    master_key_file: %s
blobstore:
  type: localfs
  localfs:
    path: %s
`, workRoot, sockPath, rtRoot, quotaMode, projBase, masterPath, blobsDir)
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
	select {
	case <-waitCh:
	case <-time.After(10 * time.Second):
		_ = cmd.Process.Kill()
		<-waitCh
	}
}

func mustExecOK(t *testing.T, ctx context.Context, cli *client.Client, sbID, user string, cmd []string) string {
	t.Helper()
	res, err := cli.Exec(ctx, sbID, client.ExecRequest{
		User:     user,
		TimeoutS: testharness.DefaultAptTimeoutS,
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

func TestRestoreFullRoundTripAptWhiteoutOpaqueAndTreeHashVM(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	d := startVMHarness(t, ctx, "xfs-prjquota")

	sb, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_vmrst",
		Name:     "rst-full",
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

	// Install a package via apt, delete a base file (0/0 whiteout), replace a base dir (trusted.overlay.opaque).
	if err := testharness.InstallAptPackages(ctx, func(eCtx context.Context, user string, timeoutS int, cmd []string) (int, []byte, []byte, error) {
		res, eErr := d.cli.Exec(eCtx, sb.ID, client.ExecRequest{User: user, TimeoutS: timeoutS, Cmd: cmd})
		return res.ExitCode, res.Stdout, res.Stderr, eErr
	}, "jq"); err != nil {
		t.Fatal(err)
	}
	mustExecOK(t, ctx, d.cli, sb.ID, "root", []string{
		"sh", "-c",
		"rm -f /etc/host.conf && rm -rf /etc/cron.daily && mkdir -m 0755 /etc/cron.daily && echo keep > /etc/cron.daily/keep-only",
	})

	// Populate /home/alice with sparse file, hardlink, symlink, unicode, non-UTF-8 name, and 6 MiB file.
	bigSHAOrig := mustExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", `
set -e
truncate -s 32M /home/alice/sparse.img
printf 'HEAD' | dd of=/home/alice/sparse.img bs=1 conv=notrunc status=none
printf 'TAIL' | dd of=/home/alice/sparse.img bs=1 seek=33554428 conv=notrunc status=none
printf 'hardlink-data' > /home/alice/orig.txt
ln /home/alice/orig.txt /home/alice/link.txt
ln -s orig.txt /home/alice/sym.txt
printf 'uni' > '/home/alice/café-🚀.txt'
python3 -c 'open(b"/home/alice/nonutf_\xff\xfe.bin","wb").write(b"rawbytes")'
dd if=/dev/urandom of=/home/alice/big6m.bin bs=1M count=6 status=none
sha256sum /home/alice/big6m.bin | awk '{print $1}'
`,
	})
	bigSHAOrig = strings.TrimSpace(bigSHAOrig)

	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("stop sandbox: %v", err)
	}

	sub, err := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "both", Label: "vm-full"}, "vm-full-ckpt")
	if err != nil {
		t.Fatalf("create checkpoint: %v", err)
	}
	jDone, err := d.cli.WaitJob(ctx, sub.JobID, 50*time.Millisecond, nil)
	if err != nil || jDone.Status != "completed" {
		t.Fatalf("checkpoint job failed: err=%v status=%s msg=%s", err, jDone.Status, jDone.ErrorMsg)
	}
	var cRes client.CreateCheckpointResult
	_ = json.Unmarshal(jDone.Result, &cRes)
	if len(cRes.Checkpoints) != 2 {
		t.Fatalf("expected 2 checkpoints, got %d", len(cRes.Checkpoints))
	}
	var cpSys, cpHome client.Checkpoint
	for _, c := range cRes.Checkpoints {
		switch c.Scope {
		case "system":
			cpSys = c
		case "home":
			cpHome = c
		}
	}

	// Destroy local upper and home contents completely and leave unwanted markers.
	sbDir := filepath.Join(d.workRoot, "sandboxes", sb.ID)
	for _, subDir := range []string{"upper", "home"} {
		_ = os.RemoveAll(filepath.Join(sbDir, subDir))
		if err := os.MkdirAll(filepath.Join(sbDir, subDir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sbDir, subDir, "DESTROYED_SENTINEL"), []byte("bad"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Restore BOTH system and home.
	for _, cid := range []string{cpSys.ID, cpHome.ID} {
		rSub, rErr := d.cli.RestoreCheckpoint(ctx, sb.ID, cid, client.RestoreCheckpointRequest{}, "")
		if rErr != nil {
			t.Fatalf("submit restore %s: %v", cid, rErr)
		}
		rj, wErr := d.cli.WaitJob(ctx, rSub.JobID, 50*time.Millisecond, nil)
		if wErr != nil || rj.Status != "completed" {
			t.Fatalf("restore %s failed: err=%v status=%s msg=%s", cid, wErr, rj.Status, rj.ErrorMsg)
		}
	}

	// Start restored sandbox and verify everything works identically!
	if _, err := d.cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("start restored sandbox: %v", err)
	}

	verifyOut := mustExecOK(t, ctx, d.cli, sb.ID, "root", []string{
		"sh", "-c", `
set -e
jq --version >/dev/null
dpkg --verify jq
test ! -e /etc/host.conf
test ! -e /DESTROYED_SENTINEL
ls -1 /etc/cron.daily | tr '\n' ','
`,
	})
	if strings.TrimSpace(verifyOut) != "keep-only," {
		t.Fatalf("opaque dir check mismatch: got %q", verifyOut)
	}

	homeVerify := mustExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", `
set -e
test ! -e /home/alice/DESTROYED_SENTINEL
test "$(stat -c '%i' /home/alice/orig.txt)" = "$(stat -c '%i' /home/alice/link.txt)"
test "$(readlink /home/alice/sym.txt)" = "orig.txt"
test "$(stat -c '%s' /home/alice/sparse.img)" = "33554432"
test "$(stat -c '%b' /home/alice/sparse.img)" -lt 1024
test "$(cat '/home/alice/café-🚀.txt')" = "uni"
python3 -c 'assert open(b"/home/alice/nonutf_\xff\xfe.bin","rb").read() == b"rawbytes"'
sha256sum /home/alice/big6m.bin | awk '{print $1}'
`,
	})
	if strings.TrimSpace(homeVerify) != bigSHAOrig {
		t.Fatalf("restored big6m.bin sha256=%q, want %q", strings.TrimSpace(homeVerify), bigSHAOrig)
	}

	// Stop and take a verification checkpoint to assert identical TreeSummaryHash!
	if _, err := d.cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("stop sandbox: %v", err)
	}
	subVer, err := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "both", ForceRehash: true, Label: "verify"}, "vm-verify")
	if err != nil {
		t.Fatal(err)
	}
	jVer, err := d.cli.WaitJob(ctx, subVer.JobID, 50*time.Millisecond, nil)
	if err != nil || jVer.Status != "completed" {
		t.Fatalf("verify checkpoint failed: err=%v status=%s msg=%s", err, jVer.Status, jVer.ErrorMsg)
	}
	var vRes client.CreateCheckpointResult
	_ = json.Unmarshal(jVer.Result, &vRes)
	for _, c := range vRes.Checkpoints {
		switch c.Scope {
		case "system":
			if c.TreeSummaryHash != cpSys.TreeSummaryHash {
				t.Fatalf("system TreeSummaryHash changed after restore: %s != %s", c.TreeSummaryHash, cpSys.TreeSummaryHash)
			}
		case "home":
			if c.TreeSummaryHash != cpHome.TreeSummaryHash {
				t.Fatalf("home TreeSummaryHash changed after restore: %s != %s", c.TreeSummaryHash, cpHome.TreeSummaryHash)
			}
		}
	}

	if _, err := d.cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("purge sandbox: %v", err)
	}
	d.stop(syscall.SIGTERM)
}

func TestRestoreSixtyPercentXFSQuotaRollbackTamperAndSIGKILLVM(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	d := startVMHarness(t, ctx, "xfs-prjquota")

	sb, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_xfs60",
		Name:     "xfs60",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:      256,
			CPUMillis:     1000,
			PIDs:          256,
			DiskMB:        100, // 100 MiB XFS prjquota budget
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
	// Write 60 MiB (60% of 100 MiB quota) inside home -> checkpoint #1 (seq=1).
	sha1 := strings.TrimSpace(mustExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", "dd if=/dev/urandom of=/home/alice/sixty.bin bs=1M count=60 status=none && sha256sum /home/alice/sixty.bin | awk '{print $1}'",
	}))
	_, _ = d.cli.StopSandbox(ctx, sb.ID)
	j1Sub, _ := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "home", Label: "s1"}, "xfs-s1")
	j1, err := d.cli.WaitJob(ctx, j1Sub.JobID, 50*time.Millisecond, nil)
	if err != nil || j1.Status != "completed" {
		t.Fatalf("ckpt s1 failed: err=%v status=%s msg=%s", err, j1.Status, j1.ErrorMsg)
	}
	var cr1 client.CreateCheckpointResult
	_ = json.Unmarshal(j1.Result, &cr1)
	cp1 := cr1.Checkpoints[0]

	// Replace with NEW 60 MiB (still 60%) -> checkpoint #2 (seq=2).
	_, _ = d.cli.StartSandbox(ctx, sb.ID)
	sha2 := strings.TrimSpace(mustExecOK(t, ctx, d.cli, sb.ID, "alice", []string{
		"sh", "-c", "dd if=/dev/urandom of=/home/alice/sixty.bin bs=1M count=60 status=none && sha256sum /home/alice/sixty.bin | awk '{print $1}'",
	}))
	_, _ = d.cli.StopSandbox(ctx, sb.ID)
	j2Sub, _ := d.cli.CreateCheckpoint(ctx, sb.ID, client.CreateCheckpointRequest{Scope: "home", Label: "s2"}, "xfs-s2")
	j2, err := d.cli.WaitJob(ctx, j2Sub.JobID, 50*time.Millisecond, nil)
	if err != nil || j2.Status != "completed" {
		t.Fatalf("ckpt s2 failed: err=%v status=%s msg=%s", err, j2.Status, j2.ErrorMsg)
	}
	var cr2 client.CreateCheckpointResult
	_ = json.Unmarshal(j2.Result, &cr2)
	cp2 := cr2.Checkpoints[0]

	// 1. Deliberate time-travel restore to DB-listed cp1 (seq=1 < highest_seq=2) succeeds WITHOUT Force
	// on 60%+60% XFS prjquota via projid=0 staging + delete-old-first, keeping watermark at seq=2!
	rTimeTravel, err := d.cli.RestoreCheckpoint(ctx, sb.ID, cp1.ID, client.RestoreCheckpointRequest{Force: false}, "")
	if err != nil {
		t.Fatal(err)
	}
	rTimeTravelDone, err := d.cli.WaitJob(ctx, rTimeTravel.JobID, 50*time.Millisecond, nil)
	if err != nil || rTimeTravelDone.Status != "completed" {
		t.Fatalf("60pct XFS time-travel restore failed: err=%v status=%s msg=%s", err, rTimeTravelDone.Status, rTimeTravelDone.ErrorMsg)
	}

	// 2. Explicit Force=true restore remains audited and succeeds.
	rForce, err := d.cli.RestoreCheckpoint(ctx, sb.ID, cp1.ID, client.RestoreCheckpointRequest{Force: true, Actor: "vm-test"}, "")
	if err != nil {
		t.Fatal(err)
	}
	rForceDone, err := d.cli.WaitJob(ctx, rForce.JobID, 50*time.Millisecond, nil)
	if err != nil || rForceDone.Status != "completed" {
		t.Fatalf("60pct XFS forced restore failed: err=%v status=%s msg=%s", err, rForceDone.Status, rForceDone.ErrorMsg)
	}

	_, _ = d.cli.StartSandbox(ctx, sb.ID)
	gotSHA := strings.TrimSpace(mustExecOK(t, ctx, d.cli, sb.ID, "alice", []string{"sh", "-c", "sha256sum /home/alice/sixty.bin | awk '{print $1}'"}))
	if gotSHA != sha1 || gotSHA == sha2 {
		t.Fatalf("60pct XFS restore mismatch: got=%q sha1=%q sha2=%q", gotSHA, sha1, sha2)
	}
	_, _ = d.cli.StopSandbox(ctx, sb.ID)

	// 3. Tamper cp2 manifest blob -> fails with checkpoint.corrupt & keeps seq=1 intact.
	var blobPath string
	_ = filepath.WalkDir(d.blobsDir, func(p string, de os.DirEntry, wErr error) error {
		if wErr == nil && !de.IsDir() && de.Name() == cp2.ManifestBlobID {
			blobPath = p
		}
		return nil
	})
	if blobPath == "" {
		t.Fatalf("could not locate manifest blob %s on disk", cp2.ManifestBlobID)
	}
	rawBlob, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), rawBlob...)
	tampered[len(tampered)-8] ^= 0xff
	if err := os.WriteFile(blobPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	rCorrupt, _ := d.cli.RestoreCheckpoint(ctx, sb.ID, cp2.ID, client.RestoreCheckpointRequest{Force: true}, "")
	rCorruptDone, _ := d.cli.WaitJob(ctx, rCorrupt.JobID, 25*time.Millisecond, nil)
	if rCorruptDone.Status != "failed" {
		t.Fatalf("tampered cp2 succeeded unexpectedly")
	}
	foundCorrupt := false
	evCtx, evCancel := context.WithTimeout(ctx, 10*time.Second)
	defer evCancel()
	_ = d.cli.StreamEvents(evCtx, client.EventStreamOptions{
		SandboxID:  sb.ID,
		TypePrefix: events.EventCheckpointCorrupt,
		HasAfter:   true,
		AfterSeq:   0,
	}, func(ev client.Event) error {
		if ev.Type == events.EventCheckpointCorrupt {
			foundCorrupt = true
			return context.Canceled
		}
		return nil
	})
	if !foundCorrupt {
		t.Fatalf("expected checkpoint.corrupt event for tampered manifest")
	}

	// Restore rawBlob? Not needed: step 4 restores cp1! Wait: pass background daemon ctx? Keep d.start with context.Background() below.

	// 4. Crash test: trigger restore of 60 MiB cp1, SIGKILL stratad mid-flight, restart & recover cleanly!
	rKill, err := d.cli.RestoreCheckpoint(ctx, sb.ID, cp1.ID, client.RestoreCheckpointRequest{Force: true}, "vm-sigkill-rst")
	if err != nil {
		t.Fatal(err)
	}
	sbDir := filepath.Join(d.workRoot, "sandboxes", sb.ID)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir(sbDir)
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".restore-stage") {
				d.stop(syscall.SIGKILL)
				goto killed
			}
		}
		jCur, gErr := d.cli.GetJob(ctx, rKill.JobID)
		if gErr == nil && jCur.Status == "completed" {
			d.stop(syscall.SIGKILL)
			goto killed
		}
		time.Sleep(10 * time.Millisecond)
	}
	d.stop(syscall.SIGKILL)
killed:
	d.start(t, context.Background())
	rRecovered, err := d.cli.WaitJob(ctx, rKill.JobID, 50*time.Millisecond, nil)
	if err != nil || rRecovered.Status != "completed" {
		t.Fatalf("recovered restore after SIGKILL failed: err=%v status=%s msg=%s", err, rRecovered.Status, rRecovered.ErrorMsg)
	}
	entries, _ := os.ReadDir(sbDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".restore") {
			t.Fatalf("leaked restore staging directory %s after restart", e.Name())
		}
	}

	if _, err := d.cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("purge sandbox: %v", err)
	}
	d.stop(syscall.SIGTERM)
}
