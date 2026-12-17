//go:build integration && linux

package rebase_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

var rebaseProjIDCounter atomic.Uint32

func TestMain(m *testing.M) {
	if os.Getenv("STRATA_ITEST") == "1" && os.Geteuid() == 0 {
		dataDir := os.Getenv("STRATA_DATA_DIR")
		if dataDir == "" {
			dataDir = "/var/lib/strata"
		}
		_ = testharness.SweepStaleTestDirs(dataDir, "itest-reb-", 290000, 2000)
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

func prepareUbuntu101And102Images(t *testing.T, ctx context.Context, workRoot string) {
	t.Helper()
	layersDst := filepath.Join(workRoot, "layers")
	imagesDst := filepath.Join(workRoot, "images")
	tmpDst := filepath.Join(workRoot, "tmp")

	// Bind-mount each cached layer subdir read-only inside writable layersDst so original inodes/ctimes
	// match .sealed StatDigest while allowing ls.Seal to publish ubuntu-24.04@1.0.2 alongside it.
	if err := os.MkdirAll(layersDst, 0o755); err != nil {
		t.Fatal(err)
	}
	cachedLayerEntries, err := os.ReadDir(filepath.Join(cachedUbuntuDataDir, "layers"))
	if err != nil {
		t.Fatalf("readdir cached layers: %v", err)
	}
	for _, ent := range cachedLayerEntries {
		if !ent.IsDir() {
			continue
		}
		srcL := filepath.Join(cachedUbuntuDataDir, "layers", ent.Name())
		dstL := filepath.Join(layersDst, ent.Name())
		if mkErr := os.MkdirAll(dstL, 0o755); mkErr != nil {
			t.Fatal(mkErr)
		}
		if mErr := syscall.Mount(srcL, dstL, "", syscall.MS_BIND, ""); mErr != nil {
			t.Fatalf("bind mount cached layer %s: %v", ent.Name(), mErr)
		}
		t.Cleanup(func() { _ = syscall.Unmount(dstL, syscall.MNT_DETACH) })
		if rErr := syscall.Mount("", dstL, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); rErr != nil {
			t.Fatalf("remount ro cached layer %s: %v", ent.Name(), rErr)
		}
	}
	// #nosec G204 -- controlled test copy of small cached image manifest JSONs
	if out, err := exec.CommandContext(ctx, "cp", "-a", filepath.Join(cachedUbuntuDataDir, "images"), imagesDst).CombinedOutput(); err != nil {
		t.Fatalf("cp cached images: %v\n%s", err, string(out))
	}

	reqRoot := true
	ls, err := layers.NewStore(layers.Options{
		LayersDir:        layersDst,
		TmpDir:           tmpDst,
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatalf("layers.NewStore: %v", err)
	}
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  imagesDst,
		LayerStore: ls,
	})
	if err != nil {
		t.Fatalf("images.NewRegistry: %v", err)
	}
	det101, err := reg.Inspect(ctx, "ubuntu-24.04@1.0.1")
	if err != nil {
		t.Fatalf("Inspect ubuntu-24.04@1.0.1: %v", err)
	}
	base101Diff, err := ls.DiffDir(det101.Manifest.BaseDigest)
	if err != nil {
		t.Fatalf("DiffDir 1.0.1: %v", err)
	}

	stage, err := ls.NewStage("ubuntu-102")
	if err != nil {
		t.Fatalf("NewStage 1.0.2: %v", err)
	}
	// Remove pre-created empty diff and reflink-clone 1.0.1's base diff cleanly into stage.DiffDir.
	_ = os.RemoveAll(stage.DiffDir)
	// #nosec G204 -- controlled XFS reflink copy of cached ubuntu base layer
	if out, err := exec.CommandContext(ctx, "cp", "-a", "--reflink=auto", base101Diff, stage.DiffDir).CombinedOutput(); err != nil {
		t.Fatalf("reflink base101 diff to 1.0.2 stage: %v\n%s", err, string(out))
	}
	_ = os.Chmod(stage.DiffDir, 0o755)
	_ = os.MkdirAll(filepath.Join(stage.DiffDir, "etc"), 0o755)
	if err := os.WriteFile(filepath.Join(stage.DiffDir, "etc", "strata-image-version"), []byte("1.0.2\n"), 0o644); err != nil {
		t.Fatalf("write marker 1.0.2: %v", err)
	}
	sbom := layers.SBOM{}
	if len(det101.Layers) > 0 {
		sbom = det101.Layers[0].SBOM
	}
	meta102, err := ls.Seal(ctx, stage, layers.SealInput{
		Name:    "ubuntu-24.04",
		Version: "1.0.2",
		Kind:    layers.KindBase,
		SBOM:    sbom,
	})
	if err != nil {
		t.Fatalf("Seal 1.0.2: %v", err)
	}
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name:         "ubuntu-24.04",
		Version:      "1.0.2",
		LayerDigests: []string{meta102.Digest},
	}); err != nil {
		t.Fatalf("Register ubuntu-24.04@1.0.2: %v", err)
	}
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
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-reb-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	projBase := 290000 + rebaseProjIDCounter.Add(100)
	t.Cleanup(func() {
		_ = testharness.CleanupWorkRoot(workRoot, dataDir, projBase, 100)
	})
	testharness.Require(t)

	blobsDir := filepath.Join(workRoot, "blobs")
	rtRoot := filepath.Join(workRoot, "runtime", "crun")
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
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

	prepareUbuntu101And102Images(t, ctx, workRoot)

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
experimental:
  rebase: true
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

func TestRebaseEndToEndAndFailureInVM(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	defer cancel()

	d := startVMHarness(t, ctx)

	srcSB, err := d.cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_reb_vm",
		Name:     "reb-src",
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
		t.Fatalf("CreateSandbox src: %v", err)
	}
	t.Cleanup(func() {
		cCtx, cCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cCancel()
		_, _ = d.cli.StopSandbox(cCtx, srcSB.ID)
		_, _ = d.cli.DeleteSandbox(cCtx, srcSB.ID, true)
	})

	if _, err := d.cli.StartSandbox(ctx, srcSB.ID); err != nil {
		t.Fatalf("StartSandbox src: %v", err)
	}

	if err := testharness.InstallAptPackages(ctx, func(eCtx context.Context, user string, timeoutS int, cmd []string) (int, []byte, []byte, error) {
		res, eErr := d.cli.Exec(eCtx, srcSB.ID, client.ExecRequest{User: user, TimeoutS: timeoutS, Cmd: cmd})
		if eErr != nil {
			return -1, nil, nil, eErr
		}
		return res.ExitCode, res.Stdout, res.Stderr, nil
	}, "tree", "sqlite3"); err != nil {
		t.Fatalf("InstallAptPackages(tree, sqlite3): %v", err)
	}

	prepCmd := []string{
		"/bin/sh", "-c",
		`mkdir -p /etc/custom && printf 'keep-cfg=1\n' > /etc/custom/keep.conf && printf 'drop-cfg=1\n' > /etc/custom/drop.conf && printf 'home-content-stable\n' > /home/alice/project.txt && chown -R alice:alice /home/alice`,
	}
	if res, eErr := d.cli.Exec(ctx, srcSB.ID, client.ExecRequest{User: "root", Cmd: prepCmd, TimeoutS: 20}); eErr != nil || res.ExitCode != 0 {
		t.Fatalf("prepCmd failed: err=%v exit=%d stderr=%s", eErr, res.ExitCode, string(res.Stderr))
	}
	if _, err := d.cli.StopSandbox(ctx, srcSB.ID); err != nil {
		t.Fatalf("StopSandbox src: %v", err)
	}

	// Checkpoint srcSB and verify inspect returns PackageManifest listing manual installs tree & sqlite3.
	cpJob, err := d.cli.CreateCheckpoint(ctx, srcSB.ID, client.CreateCheckpointRequest{Scope: "both", Mode: "consistent"}, "")
	if err != nil {
		t.Fatalf("CreateCheckpoint: %v", err)
	}
	if _, err := d.cli.WaitJob(ctx, cpJob.JobID, 200*time.Millisecond, nil); err != nil {
		t.Fatalf("WaitJob ckpt: %v", err)
	}
	cps, err := d.cli.ListCheckpoints(ctx, srcSB.ID, "system")
	if err != nil || len(cps) == 0 {
		t.Fatalf("ListCheckpoints system: err=%v len=%d", err, len(cps))
	}
	inspected, err := d.cli.GetCheckpoint(ctx, srcSB.ID, cps[0].ID)
	if err != nil || inspected.PackageManifest == nil {
		t.Fatalf("GetCheckpoint inspect missing PackageManifest: err=%v cp=%+v", err, inspected)
	}
	if !slices.Contains(inspected.PackageManifest.ManualPackages, "tree") || !slices.Contains(inspected.PackageManifest.ManualPackages, "sqlite3") {
		t.Fatalf("expected tree and sqlite3 in ManualPackages, got %v", inspected.PackageManifest.ManualPackages)
	}

	// 1. Dry-run rebase -> no new sandbox created, plan lists tree + sqlite3, etc_not_carried_over lists drop.conf.
	dryJobResp, err := d.cli.RebaseSandbox(ctx, srcSB.ID, client.RebaseRequest{
		ToImage:      "ubuntu-24.04@1.0.2",
		EtcAllowList: []string{"etc/custom/keep.conf"},
	}, "")
	if err != nil {
		t.Fatalf("dry-run RebaseSandbox: %v", err)
	}
	dryJob, err := d.cli.WaitJob(ctx, dryJobResp.JobID, 200*time.Millisecond, nil)
	if err != nil || dryJob.Status != "completed" {
		t.Fatalf("WaitJob dry-run: err=%v job=%+v", err, dryJob)
	}
	var dryRep client.RebaseReport
	if err := json.Unmarshal(dryJob.Result, &dryRep); err != nil {
		t.Fatal(err)
	}
	if dryRep.Status != "dry_run" || !slices.Contains(dryRep.Plan.ToInstall, "tree") || !slices.Contains(dryRep.Plan.EtcNotCarriedOver, "etc/custom/drop.conf") {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}

	// 2. Apply rebase -> creates reb-dst onto 1.0.2, replays tree+sqlite3, preserves home, carries allow-listed /etc only.
	applyJobResp, err := d.cli.RebaseSandbox(ctx, srcSB.ID, client.RebaseRequest{
		ToImage:      "ubuntu-24.04@1.0.2",
		Name:         "reb-dst",
		Apply:        true,
		EtcAllowList: []string{"etc/custom/keep.conf"},
	}, "")
	if err != nil {
		t.Fatalf("apply RebaseSandbox: %v", err)
	}
	applyJob, err := d.cli.WaitJob(ctx, applyJobResp.JobID, 500*time.Millisecond, nil)
	if err != nil || applyJob.Status != "completed" {
		t.Fatalf("WaitJob apply: err=%v job=%+v", err, applyJob)
	}
	var applyRep client.RebaseReport
	if err := json.Unmarshal(applyJob.Result, &applyRep); err != nil {
		t.Fatal(err)
	}
	if applyRep.TargetSandboxID != "" {
		dstID := applyRep.TargetSandboxID
		t.Cleanup(func() {
			cCtx, cCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cCancel()
			_, _ = d.cli.StopSandbox(cCtx, dstID)
			_, _ = d.cli.DeleteSandbox(cCtx, dstID, true)
		})
	}
	if applyRep.Status != "ready" || !applyRep.DpkgAuditClean || !applyRep.AptCheckPassed {
		t.Fatalf("expected ready rebase report, got %+v", applyRep)
	}

	// Start rebased sandbox and verify marker image 1.0.2, tree/sqlite3 working, home preserved, drop.conf absent, dpkg --audit clean!
	if _, err := d.cli.StartSandbox(ctx, applyRep.TargetSandboxID); err != nil {
		t.Fatalf("StartSandbox rebased dst: %v", err)
	}
	verifyCmd := []string{
		"/bin/sh", "-c",
		`test "$(cat /etc/strata-image-version)" = "1.0.2" && tree --version >/dev/null && sqlite3 --version >/dev/null && test "$(cat /home/alice/project.txt)" = "home-content-stable" && test "$(cat /etc/custom/keep.conf)" = "keep-cfg=1" && test ! -e /etc/custom/drop.conf && test -z "$(dpkg --audit)"`,
	}
	if vRes, vErr := d.cli.Exec(ctx, applyRep.TargetSandboxID, client.ExecRequest{User: "root", Cmd: verifyCmd, TimeoutS: 20}); vErr != nil || vRes.ExitCode != 0 {
		t.Fatalf("rebased sandbox verification failed: err=%v exit=%d stdout=%s stderr=%s", vErr, vRes.ExitCode, string(vRes.Stdout), string(vRes.Stderr))
	}
	if _, err := d.cli.StopSandbox(ctx, applyRep.TargetSandboxID); err != nil {
		t.Fatalf("StopSandbox dst: %v", err)
	}

	// Verify original sandbox A is completely unchanged (still 1.0.1) and startable.
	srcCheck, err := d.cli.GetSandbox(ctx, srcSB.ID)
	if err != nil || srcCheck.Image != "ubuntu-24.04@1.0.1" {
		t.Fatalf("original sandbox image changed: %v %+v", err, srcCheck)
	}
	if _, err := d.cli.StartSandbox(ctx, srcSB.ID); err != nil {
		t.Fatalf("StartSandbox src still works: %v", err)
	}

	// 3. Failure injection: inject non-existent package into src's upper dpkg status, checkpoint, rebase -> rebase_failed!
	injCmd := []string{
		"/bin/sh", "-c",
		`printf '\nPackage: nonexistent-strata-pkg-xyz\nStatus: install ok installed\nPriority: optional\nSection: misc\nMaintainer: test <test@example.com>\nArchitecture: amd64\nVersion: 1.0\nDescription: fake\n' >> /var/lib/dpkg/status && printf '\nPackage: nonexistent-strata-pkg-xyz\nArchitecture: amd64\nAuto-Installed: 0\n' >> /var/lib/apt/extended_states`,
	}
	if iRes, iErr := d.cli.Exec(ctx, srcSB.ID, client.ExecRequest{User: "root", Cmd: injCmd, TimeoutS: 20}); iErr != nil || iRes.ExitCode != 0 {
		t.Fatalf("inject fake package failed: err=%v exit=%d", iErr, iRes.ExitCode)
	}
	if _, err := d.cli.StopSandbox(ctx, srcSB.ID); err != nil {
		t.Fatalf("StopSandbox src 2: %v", err)
	}
	cp2Job, err := d.cli.CreateCheckpoint(ctx, srcSB.ID, client.CreateCheckpointRequest{Scope: "system", Mode: "consistent"}, "")
	if err != nil {
		t.Fatalf("CreateCheckpoint 2: %v", err)
	}
	if _, err := d.cli.WaitJob(ctx, cp2Job.JobID, 200*time.Millisecond, nil); err != nil {
		t.Fatalf("WaitJob cp2: %v", err)
	}
	failJobResp, err := d.cli.RebaseSandbox(ctx, srcSB.ID, client.RebaseRequest{
		ToImage: "ubuntu-24.04@1.0.2",
		Name:    "reb-fail",
		Apply:   true,
	}, "")
	if err != nil {
		t.Fatalf("fail RebaseSandbox submit: %v", err)
	}
	failJob, err := d.cli.WaitJob(ctx, failJobResp.JobID, 500*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("WaitJob fail: %v", err)
	}
	var failRep client.RebaseReport
	if err := json.Unmarshal(failJob.Result, &failRep); err != nil {
		t.Fatal(err)
	}
	if failRep.TargetSandboxID != "" {
		failID := failRep.TargetSandboxID
		t.Cleanup(func() {
			cCtx, cCancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cCancel()
			_, _ = d.cli.StopSandbox(cCtx, failID)
			_, _ = d.cli.DeleteSandbox(cCtx, failID, true)
		})
	}
	if failRep.Status != "rebase_failed" || failRep.TargetSandbox == nil || failRep.TargetSandbox.RebaseStatus != "rebase_failed" {
		t.Fatalf("expected rebase_failed report & sandbox status, got %+v", failRep)
	}
	_ = strings.Contains
}
