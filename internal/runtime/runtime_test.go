package runtime_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

func writeFakeRuntimeScript(t *testing.T, dir, argsLog, sleepPidFile string) string {
	t.Helper()
	bin := filepath.Join(dir, "fake-crun")
	// POSIX shell test fixture inside runtime_test.go simulating crun CLI semantics.
	script := fmt.Sprintf(`#!/bin/sh
set -eu
echo "$@" >> %q
if [ "$1" = "--root" ]; then
  root="$2"
  shift 2
else
  root=""
fi
cmd="$1"
shift
case "$cmd" in
  create)
    cid=""
    for a in "$@"; do cid="$a"; done
    mkdir -p "$root/$cid"
    printf 'created\n' > "$root/$cid/status"
    echo "create-ok:$cid"
    exit 0
    ;;
  start)
    cid="$1"
    printf 'running\n' > "$root/$cid/status"
    exit 0
    ;;
  state)
    cid="$1"
    if [ ! -f "$root/$cid/status" ]; then
      echo "container does not exist: $cid" >&2
      exit 1
    fi
    st=$(cat "$root/$cid/status")
    printf '{"ociVersion":"1.0.2","id":"%%s","pid":4242,"status":"%%s","bundle":"/tmp/b","rootfs":"/tmp/r"}\n' "$cid" "$st"
    exit 0
    ;;
  kill)
    exit 0
    ;;
  delete)
    cid=""
    force=0
    for a in "$@"; do
      if [ "$a" = "--force" ] || [ "$a" = "-f" ]; then force=1; else cid="$a"; fi
    done
    if [ ! -d "$root/$cid" ]; then
      echo "does not exist" >&2
      exit 1
    fi
    rm -rf "$root/$cid"
    exit 0
    ;;
  exec)
    cid=""
    for a in "$@"; do :; done
    case "$*" in
      *hang-pgid*)
        sleep 30 &
        echo "$!" > %q
        wait
        exit 0
        ;;
      *fail-7*)
        echo "intentional-stderr" >&2
        exit 7
        ;;
      *)
        echo "exec-ok:$*"
        exit 0
        ;;
    esac
    ;;
esac
exit 1
`, argsLog, sleepPidFile)
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestCrunRuncDriverCommandVectorsStateAndIdempotentDelete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	argsLog := filepath.Join(tmp, "argv.log")
	sleepPidFile := filepath.Join(tmp, "sleep.pid")
	fakeBin := writeFakeRuntimeScript(t, tmp, argsLog, sleepPidFile)

	rtRoot := filepath.Join(tmp, "rt-root")
	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  runtime.DriverCrun,
		Binary:  fakeBin,
		RootDir: rtRoot,
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewCrunRuncDriver: %v", err)
	}

	// Missing container State -> ErrNotFound.
	if _, err := drv.State(ctx, "sb_missing"); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("State missing = %v, want ErrNotFound", err)
	}
	// Delete missing without force -> ErrNotFound; with force=true -> nil.
	if err := drv.Delete(ctx, "sb_missing", false); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("Delete(force=false) missing = %v, want ErrNotFound", err)
	}
	if err := drv.Delete(ctx, "sb_missing", true); err != nil {
		t.Fatalf("Delete(force=true) missing = %v, want nil", err)
	}

	consoleLog := filepath.Join(tmp, "logs", "console.log")
	bundleDir := filepath.Join(tmp, "bundle")
	pidFile := filepath.Join(tmp, "logs", "init.pid")
	if err := drv.Create(ctx, runtime.CreateOptions{
		ContainerID:    "sb_unit1",
		BundleDir:      bundleDir,
		PidFile:        pidFile,
		ConsoleLogPath: consoleLog,
	}); err != nil {
		t.Fatalf("Create failed: %v", err)
	}

	st, err := drv.State(ctx, "sb_unit1")
	if err != nil || st.Status != runtime.StatusCreated || st.PID != 4242 {
		t.Fatalf("State after Create = %+v, err=%v", st, err)
	}

	if err := drv.Start(ctx, "sb_unit1"); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	st, err = drv.State(ctx, "sb_unit1")
	if err != nil || st.Status != runtime.StatusRunning {
		t.Fatalf("State after Start = %+v, err=%v", st, err)
	}

	var outBuf, errBuf bytes.Buffer
	res, err := drv.Exec(ctx, runtime.ExecOptions{
		ContainerID: "sb_unit1",
		Cwd:         "/home/alice",
		User:        "10000:10000",
		Env:         []string{"FOO=bar"},
		Args:        []string{"/bin/echo", "hello"},
		Stdout:      &outBuf,
		Stderr:      &errBuf,
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(outBuf.String(), "exec-ok") {
		t.Fatalf("Exec = %+v, err=%v, stdout=%q", res, err, outBuf.String())
	}

	// Non-zero exit code returns ExitCode without driver error.
	resFail, err := drv.Exec(ctx, runtime.ExecOptions{
		ContainerID: "sb_unit1",
		Args:        []string{"/bin/false", "fail-7"},
	})
	if err != nil || resFail.ExitCode != 7 {
		t.Fatalf("Exec fail-7 = %+v, err=%v, want exit=7 nil err", resFail, err)
	}

	if err := drv.Kill(ctx, "sb_unit1", syscall.SIGKILL); err != nil {
		t.Fatalf("Kill failed: %v", err)
	}
	if err := drv.Delete(ctx, "sb_unit1", true); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	// Second force delete is idempotent.
	if err := drv.Delete(ctx, "sb_unit1", true); err != nil {
		t.Fatalf("second Delete(force=true) = %v, want nil", err)
	}

	logBytes, err := os.ReadFile(argsLog)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if !slices.ContainsFunc(lines, func(s string) bool {
		return strings.Contains(s, "--root "+rtRoot+" create --bundle "+bundleDir+" --pid-file "+pidFile+" sb_unit1")
	}) {
		t.Fatalf("unexpected create argv log:\n%s", string(logBytes))
	}
	if !slices.ContainsFunc(lines, func(s string) bool {
		return strings.Contains(s, "--root "+rtRoot+" kill --all sb_unit1 KILL")
	}) {
		t.Fatalf("expected kill --all KILL argv in log:\n%s", string(logBytes))
	}
}

func TestCrunRuncDriverTimeoutKillsProcessGroup(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	argsLog := filepath.Join(tmp, "argv.log")
	sleepPidFile := filepath.Join(tmp, "sleep.pid")
	fakeBin := writeFakeRuntimeScript(t, tmp, argsLog, sleepPidFile)

	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  runtime.DriverRunc,
		Binary:  fakeBin,
		RootDir: filepath.Join(tmp, "rt-root"),
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = drv.Exec(ctx, runtime.ExecOptions{
		ContainerID: "sb_hang",
		Args:        []string{"/bin/sh", "hang-pgid"},
	})
	if !errors.Is(err, runtime.ErrTimeout) {
		t.Fatalf("Exec timeout err = %v, want ErrTimeout", err)
	}

	// Verify background sleep child in same PGID was also killed (no orphaned child process).
	if rawPid, rErr := os.ReadFile(sleepPidFile); rErr == nil {
		if pid, pErr := strconv.Atoi(strings.TrimSpace(string(rawPid))); pErr == nil && pid > 0 {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if kErr := syscall.Kill(pid, 0); errors.Is(kErr, syscall.ESRCH) {
					return
				}
				time.Sleep(25 * time.Millisecond)
			}
			t.Fatalf("background child process %d survived PGID timeout kill", pid)
		}
	}
}

type failingStartDriver struct {
	runtime.Driver
	deleted []string
}

func (d *failingStartDriver) Create(_ context.Context, _ runtime.CreateOptions) error {
	return nil
}

func (d *failingStartDriver) Start(_ context.Context, _ string) error {
	return errors.New("simulated start crash")
}

func (d *failingStartDriver) Delete(_ context.Context, id string, _ bool) error {
	d.deleted = append(d.deleted, id)
	return nil
}

type stubMountOps struct {
	mounted   []string
	unmounted []string
}

func (s *stubMountOps) EnsureLayout(sandboxDir string) (overlay.LayoutPaths, error) {
	return overlay.LayoutPaths{
		UpperDir: filepath.Join(sandboxDir, "upper"),
		WorkDir:  filepath.Join(sandboxDir, "work"),
		Rootfs:   filepath.Join(sandboxDir, "rootfs"),
		IDMapDir: filepath.Join(sandboxDir, "idmap"),
	}, nil
}

func (s *stubMountOps) EnsureDirBeneath(rootDir, rel string, _ uint32) (string, error) {
	p := filepath.Join(rootDir, rel)
	_ = os.MkdirAll(p, 0o755)
	return p, nil
}

func (s *stubMountOps) RemoveDirBeneath(rootDir, rel string) error {
	_ = os.RemoveAll(filepath.Join(rootDir, rel))
	return nil
}

func (s *stubMountOps) MountIDMapBind(_ context.Context, _, targetDir string, _ uint32) error {
	s.mounted = append(s.mounted, targetDir)
	return nil
}

func (s *stubMountOps) MountOverlay(mergedDir, _ string) error {
	s.mounted = append(s.mounted, mergedDir)
	return nil
}

func (s *stubMountOps) Unmount(targetDir string, _ bool) error {
	s.unmounted = append(s.unmounted, targetDir)
	return nil
}

func (s *stubMountOps) ReadMountInfo() ([]overlay.MountInfoEntry, error) {
	entries := make([]overlay.MountInfoEntry, 0, len(s.mounted))
	for _, mp := range s.mounted {
		entries = append(entries, overlay.MountInfoEntry{MountPoint: mp})
	}
	return entries, nil
}

func TestControllerStartFailureRollsBackOverlayAndContainer(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(filepath.Join(tmp, "layers"), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Runtime.Root = filepath.Join(tmp, "rt")

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ls, err := layers.NewStore(layers.Options{LayersDir: cfg.LayersDir(), TmpDir: cfg.TmpDir(), DB: st})
	if err != nil {
		t.Fatal(err)
	}
	stg, err := ls.NewStage("base")
	if err != nil {
		t.Fatal(err)
	}
	baseMeta, err := ls.Seal(ctx, stg, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{ImagesDir: cfg.ImagesDir(), LayerStore: ls, DB: st})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name: "ubuntu-24.04", Version: "1.0.0", LayerDigests: []string{baseMeta.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	mOps := &stubMountOps{}
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg, Ops: mOps})
	if err != nil {
		t.Fatal(err)
	}

	sbxMgr, err := sandbox.NewManager(sandbox.Options{Config: cfg, DB: st, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_rb",
		Name:     "rollback-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	argsLog := filepath.Join(tmp, "argv.log")
	fakeBin := writeFakeRuntimeScript(t, tmp, argsLog, filepath.Join(tmp, "sleep.pid"))
	baseDrv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{Driver: runtime.DriverCrun, Binary: fakeBin, RootDir: cfg.Runtime.Root})
	if err != nil {
		t.Fatal(err)
	}
	failDrv := &failingStartDriver{Driver: baseDrv}

	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:        st,
		Sandboxes: sbxMgr,
		Overlays:  ovMgr,
		Driver:    failDrv,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := ctrl.Start(ctx, sb.ID); err == nil {
		t.Fatal("expected Start to fail on simulated Start error")
	}

	// Verify rollback removed container, deleted runtime_containers row, unmounted overlays, and restored stopped state.
	if !slices.Contains(failDrv.deleted, sb.ID) {
		t.Fatalf("expected rollback Driver.Delete(%s), got %v", sb.ID, failDrv.deleted)
	}
	if len(mOps.unmounted) == 0 {
		t.Fatal("expected rollback overlay Unmount calls")
	}
	var rtCount int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM runtime_containers WHERE sandbox_id = ?`, sb.ID).Scan(&rtCount); err != nil {
		t.Fatal(err)
	}
	if rtCount != 0 {
		t.Fatalf("runtime_containers count after rollback = %d, want 0", rtCount)
	}
	after, err := sbxMgr.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.State != sandbox.StateStopped {
		t.Fatalf("sandbox state after rollback = %q, want stopped", after.State)
	}
}

type stubCgroupManager struct {
	prepared  []string
	applied   []string
	watched   []string
	unwatched []string
	frozen    []string
	thawed    []string
	destroyed []string
	scopes    []string
	freezeErr error
	thawErr   error
}

func (s *stubCgroupManager) RelativePath(sandboxID string) string {
	return "/strata.slice/" + sandboxID + ".scope"
}

func (s *stubCgroupManager) Prepare(_ context.Context, sandboxID string, _ sandbox.Limits) error {
	s.prepared = append(s.prepared, sandboxID)
	s.scopes = append(s.scopes, sandboxID)
	return nil
}

func (s *stubCgroupManager) ApplyLimits(_ context.Context, sandboxID string, _ sandbox.Limits) error {
	s.applied = append(s.applied, sandboxID)
	return nil
}

func (s *stubCgroupManager) Freeze(_ context.Context, sandboxID string) error {
	if s.freezeErr != nil {
		return s.freezeErr
	}
	s.frozen = append(s.frozen, sandboxID)
	return nil
}

func (s *stubCgroupManager) Thaw(_ context.Context, sandboxID string) error {
	if s.thawErr != nil {
		return s.thawErr
	}
	s.thawed = append(s.thawed, sandboxID)
	return nil
}

func (s *stubCgroupManager) WatchOOM(_, sandboxID string) error {
	s.watched = append(s.watched, sandboxID)
	return nil
}

func (s *stubCgroupManager) UnwatchOOM(sandboxID string) {
	s.unwatched = append(s.unwatched, sandboxID)
}

func (s *stubCgroupManager) Destroy(_ context.Context, sandboxID string) error {
	s.destroyed = append(s.destroyed, sandboxID)
	var kept []string
	for _, sc := range s.scopes {
		if sc != sandboxID {
			kept = append(kept, sc)
		}
	}
	s.scopes = kept
	return nil
}

func (s *stubCgroupManager) ListScopes(_ context.Context) ([]string, error) {
	return append([]string(nil), s.scopes...), nil
}

func (s *stubCgroupManager) Close() error { return nil }

func TestControllerStartFailureRollsBackCgroups(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(filepath.Join(tmp, "layers"), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Runtime.Root = filepath.Join(tmp, "rt")

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ls, err := layers.NewStore(layers.Options{LayersDir: cfg.LayersDir(), TmpDir: cfg.TmpDir(), DB: st})
	if err != nil {
		t.Fatal(err)
	}
	stg, err := ls.NewStage("base")
	if err != nil {
		t.Fatal(err)
	}
	baseMeta, err := ls.Seal(ctx, stg, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{ImagesDir: cfg.ImagesDir(), LayerStore: ls, DB: st})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name: "ubuntu-24.04", Version: "1.0.0", LayerDigests: []string{baseMeta.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	mOps := &stubMountOps{}
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg, Ops: mOps})
	if err != nil {
		t.Fatal(err)
	}

	sbxMgr, err := sandbox.NewManager(sandbox.Options{Config: cfg, DB: st, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_cg_rb",
		Name:     "cg-rb-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	cgStub := &stubCgroupManager{}
	fakeBin := writeFakeRuntimeScript(t, tmp, filepath.Join(tmp, "argv.log"), filepath.Join(tmp, "sleep.pid"))
	baseDrv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{Driver: runtime.DriverCrun, Binary: fakeBin, RootDir: cfg.Runtime.Root})
	if err != nil {
		t.Fatal(err)
	}
	failDrv := &failingStartDriver{Driver: baseDrv}

	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:        st,
		Sandboxes: sbxMgr,
		Overlays:  ovMgr,
		Cgroups:   cgStub,
		Driver:    failDrv,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := ctrl.Start(ctx, sb.ID); err == nil {
		t.Fatal("expected Start to fail on simulated Start error")
	}

	if !slices.Equal(cgStub.prepared, []string{sb.ID}) {
		t.Fatalf("expected cgroup Prepare(%s), got %v", sb.ID, cgStub.prepared)
	}
	if !slices.Equal(cgStub.destroyed, []string{sb.ID}) {
		t.Fatalf("expected rollback cgroup Destroy(%s), got %v", sb.ID, cgStub.destroyed)
	}
	if len(cgStub.scopes) != 0 {
		t.Fatalf("expected zero remaining scopes after rollback, got %v", cgStub.scopes)
	}
}
