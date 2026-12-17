package runtime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	stratanet "github.com/jklqw/strata/internal/net"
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

	if err := os.MkdirAll(filepath.Join(rtRoot, "stale_dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	listed, err := drv.List(ctx)
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(listed) != 1 || listed[0].ID != "sb_unit1" || listed[0].Status != runtime.StatusRunning {
		t.Fatalf("List = %+v, want [sb_unit1 running]", listed)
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
	mu        sync.Mutex
	active    map[string]bool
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

func (s *stubMountOps) addMount(targetDir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active == nil {
		s.active = make(map[string]bool)
	}
	s.active[targetDir] = true
	s.mounted = append(s.mounted, targetDir)
}

func (s *stubMountOps) MountIDMapBind(_ context.Context, _, targetDir string, _ uint32) error {
	s.addMount(targetDir)
	return nil
}

func (s *stubMountOps) MountOverlay(mergedDir, _ string) error {
	s.addMount(mergedDir)
	return nil
}

func (s *stubMountOps) Unmount(targetDir string, _ bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, targetDir)
	s.unmounted = append(s.unmounted, targetDir)
	return nil
}

func (s *stubMountOps) ReadMountInfo() ([]overlay.MountInfoEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries := make([]overlay.MountInfoEntry, 0, len(s.active))
	for mp := range s.active {
		entries = append(entries, overlay.MountInfoEntry{MountPoint: mp})
	}
	slices.SortFunc(entries, func(a, b overlay.MountInfoEntry) int {
		return strings.Compare(a.MountPoint, b.MountPoint)
	})
	return entries, nil
}

func (s *stubMountOps) activeList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.active))
	for mp := range s.active {
		out = append(out, mp)
	}
	slices.Sort(out)
	return out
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
	mu        sync.Mutex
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
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prepared = append(s.prepared, sandboxID)
	s.scopes = append(s.scopes, sandboxID)
	return nil
}

func (s *stubCgroupManager) ApplyLimits(_ context.Context, sandboxID string, _ sandbox.Limits) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applied = append(s.applied, sandboxID)
	return nil
}

func (s *stubCgroupManager) Freeze(_ context.Context, sandboxID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.freezeErr != nil {
		return s.freezeErr
	}
	s.frozen = append(s.frozen, sandboxID)
	return nil
}

func (s *stubCgroupManager) Thaw(_ context.Context, sandboxID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.thawErr != nil {
		return s.thawErr
	}
	s.thawed = append(s.thawed, sandboxID)
	return nil
}

func (s *stubCgroupManager) WatchOOM(_, sandboxID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watched = append(s.watched, sandboxID)
	return nil
}

func (s *stubCgroupManager) UnwatchOOM(sandboxID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unwatched = append(s.unwatched, sandboxID)
}

func (s *stubCgroupManager) Destroy(_ context.Context, sandboxID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	s.mu.Lock()
	defer s.mu.Unlock()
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

type readyFakeDriver struct {
	*runtime.CrunRuncDriver
	mu         sync.Mutex
	consoleLog map[string]string
	kills      []string
	deletes    []string
	stateFn    func(ctx context.Context, containerID string) (*runtime.ContainerState, error)
	execFn     func(ctx context.Context, opts runtime.ExecOptions) (runtime.ExecResult, error)
}

func (d *readyFakeDriver) State(ctx context.Context, containerID string) (*runtime.ContainerState, error) {
	d.mu.Lock()
	fn := d.stateFn
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, containerID)
	}
	return d.CrunRuncDriver.State(ctx, containerID)
}

func (d *readyFakeDriver) Exec(ctx context.Context, opts runtime.ExecOptions) (runtime.ExecResult, error) {
	d.mu.Lock()
	fn := d.execFn
	d.mu.Unlock()
	if fn != nil {
		return fn(ctx, opts)
	}
	return d.CrunRuncDriver.Exec(ctx, opts)
}

func (d *readyFakeDriver) Create(ctx context.Context, opts runtime.CreateOptions) error {
	d.mu.Lock()
	if d.consoleLog == nil {
		d.consoleLog = make(map[string]string)
	}
	d.consoleLog[opts.ContainerID] = opts.ConsoleLogPath
	d.mu.Unlock()
	return d.CrunRuncDriver.Create(ctx, opts)
}

func (d *readyFakeDriver) Start(ctx context.Context, containerID string) error {
	if err := d.CrunRuncDriver.Start(ctx, containerID); err != nil {
		return err
	}
	d.mu.Lock()
	logPath := d.consoleLog[containerID]
	d.mu.Unlock()
	if logPath != "" {
		f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		_, writeErr := f.WriteString("strata-init: ready uid=10000\n")
		_ = f.Close()
		if writeErr != nil {
			return writeErr
		}
	}
	return nil
}

func (d *readyFakeDriver) Kill(ctx context.Context, containerID string, sig syscall.Signal) error {
	d.mu.Lock()
	d.kills = append(d.kills, containerID)
	d.mu.Unlock()
	return d.CrunRuncDriver.Kill(ctx, containerID, sig)
}

func (d *readyFakeDriver) Delete(ctx context.Context, containerID string, force bool) error {
	d.mu.Lock()
	d.deletes = append(d.deletes, containerID)
	d.mu.Unlock()
	return d.CrunRuncDriver.Delete(ctx, containerID, force)
}

type controllerTestHarness struct {
	cfg    *config.Config
	st     *store.Store
	bus    *events.Bus
	sbxMgr *sandbox.Manager
	ovMgr  *overlay.Manager
	mOps   *stubMountOps
	cgStub *stubCgroupManager
	drv    *readyFakeDriver
	ctrl   *runtime.Controller
	mux    *http.ServeMux
}

func newControllerTestHarness(t *testing.T, faultHook func(step, sandboxID string) error) *controllerTestHarness {
	t.Helper()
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
	t.Cleanup(func() { _ = st.Close() })

	bus := events.NewBus(st, 200)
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
	cgStub := &stubCgroupManager{}
	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:        cfg,
		DB:            st,
		Registry:      reg,
		Bus:           bus,
		LimitsApplier: cgStub,
	})
	if err != nil {
		t.Fatal(err)
	}

	fakeBin := writeFakeRuntimeScript(t, tmp, filepath.Join(tmp, "argv.log"), filepath.Join(tmp, "sleep.pid"))
	baseDrv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  runtime.DriverCrun,
		Binary:  fakeBin,
		RootDir: cfg.Runtime.Root,
	})
	if err != nil {
		t.Fatal(err)
	}
	drv := &readyFakeDriver{CrunRuncDriver: baseDrv}

	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Cgroups:      cgStub,
		Driver:       drv,
		Bus:          bus,
		SandboxesDir: cfg.SandboxesDir(),
		FaultHook:    faultHook,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	mux := http.NewServeMux()
	sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{
		Manager:          sbxMgr,
		LifecycleHandler: ctrl.HandleLifecycle,
	})

	return &controllerTestHarness{
		cfg:    cfg,
		st:     st,
		bus:    bus,
		sbxMgr: sbxMgr,
		ovMgr:  ovMgr,
		mOps:   mOps,
		cgStub: cgStub,
		drv:    drv,
		ctrl:   ctrl,
		mux:    mux,
	}
}

func doLifecycleHTTP(t *testing.T, mux *http.ServeMux, sandboxID, action string) (int, *sandbox.Sandbox) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/sandboxes/"+sandboxID+":"+action, nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code == http.StatusOK {
		var sb sandbox.Sandbox
		if err := json.Unmarshal(rec.Body.Bytes(), &sb); err != nil {
			t.Fatalf("decode %s response: %v (%s)", action, err, rec.Body.String())
		}
		return rec.Code, &sb
	}
	return rec.Code, nil
}

func TestControllerLifecyclePauseResumeRestartAndHTTP(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newControllerTestHarness(t, nil)

	sb, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_life",
		Name:     "life-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Negative conflict checks from stopped state.
	if code, _ := doLifecycleHTTP(t, h.mux, sb.ID, "pause"); code != http.StatusConflict {
		t.Fatalf("pause while stopped HTTP status = %d, want 409", code)
	}
	if code, _ := doLifecycleHTTP(t, h.mux, sb.ID, "resume"); code != http.StatusConflict {
		t.Fatalf("resume while stopped HTTP status = %d, want 409", code)
	}
	if code, _ := doLifecycleHTTP(t, h.mux, sb.ID, "unknown"); code != http.StatusNotImplemented {
		t.Fatalf("unknown lifecycle action HTTP status = %d, want 501", code)
	}

	// Start -> running.
	if code, got := doLifecycleHTTP(t, h.mux, sb.ID, "start"); code != http.StatusOK || got.State != sandbox.StateRunning {
		t.Fatalf("start = (%d, %+v), want 200 running", code, got)
	}
	if !slices.Contains(h.cgStub.watched, sb.ID) {
		t.Fatalf("expected WatchOOM(%s), got %v", sb.ID, h.cgStub.watched)
	}

	// Pause -> paused (+ idempotent retry).
	if code, got := doLifecycleHTTP(t, h.mux, sb.ID, "pause"); code != http.StatusOK || got.State != sandbox.StatePaused {
		t.Fatalf("pause = (%d, %+v), want 200 paused", code, got)
	}
	if code, got := doLifecycleHTTP(t, h.mux, sb.ID, "pause"); code != http.StatusOK || got.State != sandbox.StatePaused {
		t.Fatalf("idempotent pause = (%d, %+v), want 200 paused", code, got)
	}
	if len(h.cgStub.frozen) != 1 || h.cgStub.frozen[0] != sb.ID {
		t.Fatalf("expected single Freeze(%s), got %v", sb.ID, h.cgStub.frozen)
	}
	if code, _ := doLifecycleHTTP(t, h.mux, sb.ID, "start"); code != http.StatusConflict {
		t.Fatalf("start while paused HTTP status = %d, want 409", code)
	}

	// Freeze failure rolls back pausing -> running.
	_, err = h.ctrl.Resume(ctx, sb.ID)
	if err != nil {
		t.Fatalf("Resume failed: %v", err)
	}
	h.cgStub.freezeErr = errors.New("simulated cgroup freeze failure")
	if _, pErr := h.ctrl.Pause(ctx, sb.ID); pErr == nil {
		t.Fatal("expected Pause to fail on freezeErr")
	}
	h.cgStub.freezeErr = nil
	afterFreezeFail, err := h.sbxMgr.Get(ctx, sb.ID)
	if err != nil || afterFreezeFail.State != sandbox.StateRunning {
		t.Fatalf("state after failed Pause = %v, err=%v; want running", afterFreezeFail, err)
	}

	// Pause again then Restart -> running.
	if code, got := doLifecycleHTTP(t, h.mux, sb.ID, "pause"); code != http.StatusOK || got.State != sandbox.StatePaused {
		t.Fatalf("second pause = (%d, %+v)", code, got)
	}
	if code, got := doLifecycleHTTP(t, h.mux, sb.ID, "restart"); code != http.StatusOK || got.State != sandbox.StateRunning {
		t.Fatalf("restart = (%d, %+v), want 200 running", code, got)
	}

	// Simulate container disappearing before Pause -> transitions to stopped and emits sandbox.crashed.
	if err := h.drv.Delete(ctx, sb.ID, true); err != nil {
		t.Fatal(err)
	}
	if code, _ := doLifecycleHTTP(t, h.mux, sb.ID, "pause"); code != http.StatusConflict {
		t.Fatalf("pause with vanished container status = %d, want 409", code)
	}
	afterCrash, err := h.sbxMgr.Get(ctx, sb.ID)
	if err != nil || afterCrash.State != sandbox.StateStopped {
		t.Fatalf("state after vanished container pause = %v, err=%v; want stopped", afterCrash, err)
	}
	if len(h.mOps.activeList()) != 0 || len(h.cgStub.scopes) != 0 {
		t.Fatalf("expected clean mounts=%v scopes=%v after vanished container cleanup", h.mOps.activeList(), h.cgStub.scopes)
	}
	evs, err := h.bus.ListSince(ctx, 0, events.Filter{SandboxID: sb.ID, TypePrefix: events.EventSandboxCrashed})
	if err != nil || len(evs) == 0 {
		t.Fatalf("expected sandbox.crashed event after vanished container pause, got %+v (err=%v)", evs, err)
	}

	// Clean Stop from paused after restarting works cleanly too.
	if code, got := doLifecycleHTTP(t, h.mux, sb.ID, "start"); code != http.StatusOK || got.State != sandbox.StateRunning {
		t.Fatalf("restart after crash = (%d, %+v)", code, got)
	}
	if code, got := doLifecycleHTTP(t, h.mux, sb.ID, "stop"); code != http.StatusOK || got.State != sandbox.StateStopped {
		t.Fatalf("stop = (%d, %+v), want 200 stopped", code, got)
	}
	if len(h.mOps.activeList()) != 0 || len(h.cgStub.scopes) != 0 {
		t.Fatalf("leftover mounts=%v scopes=%v after stop", h.mOps.activeList(), h.cgStub.scopes)
	}
}

func TestControllerFaultInjectionRollbacks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	faultSteps := []string{
		"start.after_transition",
		"start.after_overlay",
		"start.after_cgroup",
		"start.after_create",
		"start.after_start",
	}

	for _, step := range faultSteps {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			armed := true
			h := newControllerTestHarness(t, func(gotStep, _ string) error {
				if armed && gotStep == step {
					return errors.New("injected fault at " + gotStep)
				}
				return nil
			})
			sb, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
				OwnerID:  "u_flt",
				Name:     "flt-box",
				Username: "alice",
				Image:    "ubuntu-24.04@1.0.0",
			})
			if err != nil {
				t.Fatal(err)
			}

			if _, err := h.ctrl.Start(ctx, sb.ID); err == nil {
				t.Fatalf("expected Start error at fault %s", step)
			}
			got, err := h.sbxMgr.Get(ctx, sb.ID)
			if err != nil || got.State != sandbox.StateStopped {
				t.Fatalf("state after fault %s = %v (err=%v), want stopped", step, got, err)
			}
			if len(h.mOps.activeList()) != 0 {
				t.Fatalf("mounts leaked after fault %s: %v", step, h.mOps.activeList())
			}
			if len(h.cgStub.scopes) != 0 {
				t.Fatalf("cgroup scopes leaked after fault %s: %v", step, h.cgStub.scopes)
			}
			if listed, _ := h.drv.List(ctx); len(listed) != 0 {
				t.Fatalf("containers leaked after fault %s: %+v", step, listed)
			}

			// Clearing fault allows clean recovery Start.
			armed = false
			started, err := h.ctrl.Start(ctx, sb.ID)
			if err != nil || started.State != sandbox.StateRunning {
				t.Fatalf("recovery Start after %s failed: %+v, err=%v", step, started, err)
			}
		})
	}

	t.Run("pause.after_freeze_and_stop.after_kill", func(t *testing.T) {
		t.Parallel()
		failStep := "pause.after_freeze"
		h := newControllerTestHarness(t, func(gotStep, _ string) error {
			if gotStep == failStep {
				return errors.New("injected fault at " + gotStep)
			}
			return nil
		})
		sb, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
			OwnerID:  "u_flt2",
			Name:     "flt-box2",
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.0",
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.ctrl.Start(ctx, sb.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ctrl.Pause(ctx, sb.ID); err == nil {
			t.Fatal("expected Pause fault error")
		}
		got, err := h.sbxMgr.Get(ctx, sb.ID)
		if err != nil || got.State != sandbox.StateRunning {
			t.Fatalf("state after pause.after_freeze = %v (err=%v), want running", got, err)
		}
		if !slices.Contains(h.cgStub.thawed, sb.ID) {
			t.Fatalf("expected rollback Thaw(%s), got %v", sb.ID, h.cgStub.thawed)
		}

		failStep = "stop.after_kill"
		if _, err := h.ctrl.Stop(ctx, sb.ID); err == nil {
			t.Fatal("expected Stop fault error")
		}
		got, err = h.sbxMgr.Get(ctx, sb.ID)
		if err != nil || got.State != sandbox.StateError {
			t.Fatalf("state after stop.after_kill = %v (err=%v), want error", got, err)
		}
		if len(h.mOps.activeList()) != 0 || len(h.cgStub.scopes) != 0 {
			t.Fatalf("leaked mounts=%v scopes=%v after stop.after_kill", h.mOps.activeList(), h.cgStub.scopes)
		}

		// Restart recovers from StateError when fault cleared.
		failStep = ""
		restarted, err := h.ctrl.Restart(ctx, sb.ID)
		if err != nil || restarted.State != sandbox.StateRunning {
			t.Fatalf("Restart from StateError failed: %+v, err=%v", restarted, err)
		}
	})
}

func TestControllerReconcile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newControllerTestHarness(t, nil)

	createStarted := func(name string) *sandbox.Sandbox {
		sb, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
			OwnerID:  "u_rec",
			Name:     name,
			Username: "alice",
			Image:    "ubuntu-24.04@1.0.0",
		})
		if err != nil {
			t.Fatal(err)
		}
		sb, err = h.ctrl.Start(ctx, sb.ID)
		if err != nil {
			t.Fatalf("Start(%s): %v", name, err)
		}
		return sb
	}

	// 1. Surviving running & paused sandboxes.
	sbSurvive := createStarted("survive-run")
	sbSurvivePaused := createStarted("survive-pause")
	if _, err := h.ctrl.Pause(ctx, sbSurvivePaused.ID); err != nil {
		t.Fatal(err)
	}

	// 2. Crashed running & paused sandboxes (container gone before reconcile).
	sbCrashRun := createStarted("crash-run")
	if err := h.drv.Delete(ctx, sbCrashRun.ID, true); err != nil {
		t.Fatal(err)
	}
	sbCrashPause := createStarted("crash-pause")
	if _, err := h.ctrl.Pause(ctx, sbCrashPause.ID); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(h.cfg.Runtime.Root, sbCrashPause.ID, "status"), []byte("stopped\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Interrupted mid-transition states (starting, pausing, stopping).
	sbMidStart := createStarted("mid-start")
	if _, err := h.st.DB().ExecContext(ctx, `UPDATE sandboxes SET state = ? WHERE id = ?`, string(sandbox.StateStarting), sbMidStart.ID); err != nil {
		t.Fatal(err)
	}
	sbMidPause := createStarted("mid-pause")
	if _, err := h.st.DB().ExecContext(ctx, `UPDATE sandboxes SET state = ? WHERE id = ?`, string(sandbox.StatePausing), sbMidPause.ID); err != nil {
		t.Fatal(err)
	}
	sbMidStop := createStarted("mid-stop")
	if _, err := h.st.DB().ExecContext(ctx, `UPDATE sandboxes SET state = ? WHERE id = ?`, string(sandbox.StateStopping), sbMidStop.ID); err != nil {
		t.Fatal(err)
	}

	// 4. Orphan container, stale runtime DB record for stopped sandbox, orphan cgroup scope, untracked sandbox mount, plus unrelated foreign mount.
	if err := h.drv.Create(ctx, runtime.CreateOptions{
		ContainerID: "sb_orphan_rt",
		BundleDir:   filepath.Join(h.cfg.DataDir, "orphan-bundle"),
	}); err != nil {
		t.Fatal(err)
	}
	sbOrphanDB, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_rec",
		Name:     "orphan-db-row",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	nowNS := time.Now().UTC().UnixNano()
	if _, err := h.st.DB().ExecContext(ctx, `
		INSERT INTO runtime_containers (sandbox_id, driver, runtime_root, bundle_dir, pid_file, console_log_path, pid, status, created_at, updated_at)
		VALUES (?, 'crun', ?, '/tmp/b', '/tmp/p', '/tmp/c', 9999, 'running', ?, ?)`,
		sbOrphanDB.ID, h.cfg.Runtime.Root, nowNS, nowNS,
	); err != nil {
		t.Fatal(err)
	}
	h.cgStub.scopes = append(h.cgStub.scopes, "sb_orphan_cg")
	untrackedIDMap := filepath.Join(h.cfg.SandboxesDir(), "sb_orphan_mnt", "idmap", "00")
	untrackedRootfs := filepath.Join(h.cfg.SandboxesDir(), "sb_orphan_mnt", "rootfs")
	foreignMount := "/mnt/foreign-host-mount"
	h.mOps.addMount(untrackedIDMap)
	h.mOps.addMount(untrackedRootfs)
	h.mOps.addMount(foreignMount)

	watchedBefore := len(h.cgStub.watched)
	frozenBefore := len(h.cgStub.frozen)

	if err := h.ctrl.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile returned error: %v", err)
	}

	// Surviving running & paused stay alive with OOM watchers / freezer reinforced.
	if g, err := h.sbxMgr.Get(ctx, sbSurvive.ID); err != nil || g.State != sandbox.StateRunning {
		t.Fatalf("sbSurvive = %v (err=%v), want running", g, err)
	}
	if g, err := h.sbxMgr.Get(ctx, sbSurvivePaused.ID); err != nil || g.State != sandbox.StatePaused {
		t.Fatalf("sbSurvivePaused = %v (err=%v), want paused", g, err)
	}
	if len(h.cgStub.watched) < watchedBefore+2 {
		t.Fatalf("expected WatchOOM re-attached for surviving sandboxes: before=%d after=%d", watchedBefore, len(h.cgStub.watched))
	}
	if len(h.cgStub.frozen) < frozenBefore+1 {
		t.Fatalf("expected Freeze reinforced for surviving paused sandbox")
	}

	// Crashed & interrupted sandboxes all wound cleanly down to stopped + crashed events where appropriate.
	for _, tc := range []struct {
		id          string
		wantCrashed bool
	}{
		{sbCrashRun.ID, true},
		{sbCrashPause.ID, true},
		{sbMidStart.ID, false},
		{sbMidPause.ID, false},
		{sbMidStop.ID, false},
	} {
		g, err := h.sbxMgr.Get(ctx, tc.id)
		if err != nil || g.State != sandbox.StateStopped {
			t.Fatalf("sandbox %s after reconcile = %v (err=%v), want stopped", tc.id, g, err)
		}
		evs, eErr := h.bus.ListSince(ctx, 0, events.Filter{SandboxID: tc.id, TypePrefix: events.EventSandboxCrashed})
		if eErr != nil {
			t.Fatal(eErr)
		}
		if tc.wantCrashed && len(evs) == 0 {
			t.Fatalf("expected sandbox.crashed event for %s", tc.id)
		}
		if !tc.wantCrashed && len(evs) != 0 {
			t.Fatalf("unexpected sandbox.crashed event for interrupted %s: %+v", tc.id, evs)
		}
	}

	// Orphan artifacts removed; only surviving sandboxes remain in scopes/containers.
	if _, err := h.drv.State(ctx, "sb_orphan_rt"); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("orphan container sb_orphan_rt still exists: err=%v", err)
	}
	var orphanRowCount int
	if err := h.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM runtime_containers WHERE sandbox_id = ?`, sbOrphanDB.ID).Scan(&orphanRowCount); err != nil {
		t.Fatal(err)
	}
	if orphanRowCount != 0 {
		t.Fatalf("stale runtime_containers row for %s still present", sbOrphanDB.ID)
	}
	for _, sc := range h.cgStub.scopes {
		if sc != sbSurvive.ID && sc != sbSurvivePaused.ID {
			t.Fatalf("unexpected leftover cgroup scope after reconcile: %q", sc)
		}
	}

	// Untracked sandbox mounts removed, foreign host mount untouched!
	activeMounts := h.mOps.activeList()
	if !slices.Contains(activeMounts, foreignMount) {
		t.Fatalf("foreign non-strata mount %q was touched by reconcile! active=%v", foreignMount, activeMounts)
	}
	for _, mp := range activeMounts {
		if strings.Contains(mp, "sb_orphan_mnt") || strings.Contains(mp, sbCrashRun.ID) || strings.Contains(mp, sbCrashPause.ID) ||
			strings.Contains(mp, sbMidStart.ID) || strings.Contains(mp, sbMidPause.ID) || strings.Contains(mp, sbMidStop.ID) {
			t.Fatalf("leftover non-active sandbox mount after reconcile: %q", mp)
		}
	}
}

func TestCrunRuncDriverExecErrorClassificationAndControllerReadinessRetry(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	tmp := t.TempDir()

	// Part 1: CrunRuncDriver.Exec classifies ErrTransient and ErrNotFound even when opts.Stderr is provided.
	bin := filepath.Join(tmp, "fake-crun-err")
	script := `#!/bin/sh
set -eu
for a in "$@"; do :; done
case "$*" in
  *transient-err*)
    echo "2026-12-04T00:00:00Z: error loading config.json" >&2
    exit 1
    ;;
  *notfound-err*)
    echo "container does not exist" >&2
    exit 1
    ;;
  *guest-fail-3*)
    echo "guest cmd error" >&2
    exit 3
    ;;
  *)
    echo "ok"
    exit 0
    ;;
esac
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  runtime.DriverCrun,
		Binary:  bin,
		RootDir: filepath.Join(tmp, "rt"),
		Timeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	var stderrBuf bytes.Buffer
	if _, err := drv.Exec(ctx, runtime.ExecOptions{
		ContainerID: "sb_1",
		Args:        []string{"transient-err"},
		Stderr:      &stderrBuf,
	}); !errors.Is(err, runtime.ErrTransient) {
		t.Fatalf("expected ErrTransient with opts.Stderr set, got %v (stderr=%q)", err, stderrBuf.String())
	}

	stderrBuf.Reset()
	if _, err := drv.Exec(ctx, runtime.ExecOptions{
		ContainerID: "sb_1",
		Args:        []string{"notfound-err"},
		Stderr:      &stderrBuf,
	}); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("expected ErrNotFound with opts.Stderr set, got %v (stderr=%q)", err, stderrBuf.String())
	}

	stderrBuf.Reset()
	res, err := drv.Exec(ctx, runtime.ExecOptions{
		ContainerID: "sb_1",
		Args:        []string{"guest-fail-3"},
		Stderr:      &stderrBuf,
	})
	if err != nil || res.ExitCode != 3 || !strings.Contains(stderrBuf.String(), "guest cmd error") {
		t.Fatalf("expected ExitCode=3 nil err for guest failure, got res=%+v err=%v stderr=%q", res, err, stderrBuf.String())
	}

	// Part 2: Controller.Exec waits for running state & strata-init ready, retries only on ErrTransient.
	h := newControllerTestHarness(t, nil)
	sb, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_exec",
		Name:     "exec-retry",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := h.ctrl.Exec(ctx, sb.ID, runtime.ExecOptions{Args: []string{"/bin/true"}}); !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("expected ErrConflict when sandbox is stopped, got %v", err)
	}

	if _, err := h.sbxMgr.TransitionState(ctx, sb.ID, sandbox.StateStopped, sandbox.StateStarting); err != nil {
		t.Fatal(err)
	}
	if _, err := h.sbxMgr.TransitionState(ctx, sb.ID, sandbox.StateStarting, sandbox.StateRunning); err != nil {
		t.Fatal(err)
	}
	sbDir, err := h.sbxMgr.SandboxDir(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	consoleLog := filepath.Join(sbDir, "logs", "console.log")
	if err := os.MkdirAll(filepath.Dir(consoleLog), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(consoleLog, []byte("booting\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stMu sync.Mutex
	curState := runtime.StatusCreated
	h.drv.mu.Lock()
	h.drv.stateFn = func(_ context.Context, id string) (*runtime.ContainerState, error) {
		stMu.Lock()
		defer stMu.Unlock()
		return &runtime.ContainerState{ID: id, PID: 777, Status: curState}, nil
	}
	var attempts int
	h.drv.execFn = func(_ context.Context, opts runtime.ExecOptions) (runtime.ExecResult, error) {
		stMu.Lock()
		attempts++
		n := attempts
		stMu.Unlock()
		if len(opts.Args) > 0 && opts.Args[0] == "/bin/fail2" {
			return runtime.ExecResult{ExitCode: 2}, nil
		}
		if n == 1 {
			return runtime.ExecResult{}, fmt.Errorf("%w: crun exec: error loading config.json", runtime.ErrTransient)
		}
		return runtime.ExecResult{ExitCode: 0}, nil
	}
	h.drv.mu.Unlock()

	go func() {
		time.Sleep(60 * time.Millisecond)
		stMu.Lock()
		curState = runtime.StatusRunning
		stMu.Unlock()
		_ = os.WriteFile(consoleLog, []byte("booting\nstrata-init: ready\n"), 0o600)
	}()

	if _, err := h.ctrl.Exec(ctx, sb.ID, runtime.ExecOptions{Args: []string{"/bin/id"}}); err != nil {
		t.Fatalf("Controller.Exec failed after readiness transition + transient retry: %v", err)
	}
	stMu.Lock()
	gotAttempts := attempts
	stMu.Unlock()
	if gotAttempts != 2 {
		t.Fatalf("expected 2 exec attempts (1 transient + 1 success), got %d", gotAttempts)
	}

	// Normal guest non-zero exit code must NOT trigger retries.
	stMu.Lock()
	attempts = 0
	stMu.Unlock()
	resFail, err := h.ctrl.Exec(ctx, sb.ID, runtime.ExecOptions{Args: []string{"/bin/fail2"}})
	if err != nil || resFail.ExitCode != 2 {
		t.Fatalf("expected ExitCode=2 nil err, got res=%+v err=%v", resFail, err)
	}
	stMu.Lock()
	gotAttempts = attempts
	stMu.Unlock()
	if gotAttempts != 1 {
		t.Fatalf("expected non-zero guest command exit not to retry, got %d attempts", gotAttempts)
	}

	// If container stops while returning ErrTransient, retry must abort immediately.
	h.drv.mu.Lock()
	h.drv.execFn = func(_ context.Context, _ runtime.ExecOptions) (runtime.ExecResult, error) {
		stMu.Lock()
		curState = runtime.StatusStopped
		stMu.Unlock()
		return runtime.ExecResult{}, fmt.Errorf("%w: error loading config.json", runtime.ErrTransient)
	}
	h.drv.mu.Unlock()
	if _, err := h.ctrl.Exec(ctx, sb.ID, runtime.ExecOptions{Args: []string{"/bin/id"}}); !errors.Is(err, runtime.ErrTransient) {
		t.Fatalf("expected aborted transient error when container stopped, got %v", err)
	}
}

type stubNetworkManager struct {
	mu        sync.Mutex
	setups    []string
	teardowns []string
	reconcile []map[string]bool
	netnsPath string
	dns       []string
}

func (s *stubNetworkManager) SetupSandbox(_ context.Context, sb *sandbox.Sandbox) (*stratanet.SandboxNet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setups = append(s.setups, sb.ID)
	p := s.netnsPath
	if p == "" {
		p = "/run/netns/strata-" + sb.ID
	}
	dns := s.dns
	if len(dns) == 0 {
		dns = []string{"10.88.0.1"}
	}
	return &stratanet.SandboxNet{
		SandboxID:  sb.ID,
		NetnsName:  "strata-" + sb.ID,
		NetnsPath:  p,
		HostVeth:   stratanet.HostVethName(sb.ID),
		IPAddr:     "10.88.0.2",
		GatewayIP:  "10.88.0.1",
		DNSServers: dns,
	}, nil
}

func (s *stubNetworkManager) TeardownSandbox(_ context.Context, sandboxID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.teardowns = append(s.teardowns, sandboxID)
	return nil
}

func (s *stubNetworkManager) Reconcile(_ context.Context, activeIDs map[string]bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make(map[string]bool, len(activeIDs))
	for k, v := range activeIDs {
		cp[k] = v
	}
	s.reconcile = append(s.reconcile, cp)
	return nil
}

func TestControllerNetworkManagerLifecycleRollbackAndReconcile(t *testing.T) {
	ctx := context.Background()
	netStub := &stubNetworkManager{dns: []string{"10.88.10.1"}}

	// 1. Fault right after net setup triggers deterministic TeardownSandbox rollback.
	hFault := newControllerTestHarness(t, func(step, _ string) error {
		if step == "start.after_net" {
			return errors.New("simulated network fault")
		}
		return nil
	})
	ctrlFault, err := runtime.NewController(runtime.ControllerOptions{
		DB:           hFault.st,
		Sandboxes:    hFault.sbxMgr,
		Overlays:     hFault.ovMgr,
		Cgroups:      hFault.cgStub,
		Net:          netStub,
		Driver:       hFault.drv,
		Bus:          hFault.bus,
		SandboxesDir: hFault.cfg.SandboxesDir(),
		FaultHook: func(step, _ string) error {
			if step == "start.after_net" {
				return errors.New("simulated network fault")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sbFault, err := hFault.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID: "u_net_rb", Name: "net-rb", Username: "alice", Image: "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrlFault.Start(ctx, sbFault.ID); err == nil {
		t.Fatal("expected Start failure on start.after_net")
	}
	if !slices.Equal(netStub.setups, []string{sbFault.ID}) || !slices.Equal(netStub.teardowns, []string{sbFault.ID}) {
		t.Fatalf("expected Setup+Teardown rollback for %s, setups=%v teardowns=%v", sbFault.ID, netStub.setups, netStub.teardowns)
	}

	// 2. Normal Start -> Stop -> Reconcile passes NetnsPath, DNSServers, and cleans up.
	netStub2 := &stubNetworkManager{dns: []string{"10.88.20.1"}}
	h := newControllerTestHarness(t, nil)
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           h.st,
		Sandboxes:    h.sbxMgr,
		Overlays:     h.ovMgr,
		Cgroups:      h.cgStub,
		Net:          netStub2,
		Driver:       h.drv,
		Bus:          h.bus,
		SandboxesDir: h.cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sb, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID: "u_net_ok", Name: "net-ok", Username: "alice", Image: "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctrl.Start(ctx, sb.ID); err != nil {
		t.Fatalf("Start: %v", err)
	}
	sbDir, _ := h.sbxMgr.SandboxDir(sb.ID)
	cfgBytes, err := os.ReadFile(filepath.Join(sbDir, "bundle", "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfgBytes), "/run/netns/strata-"+sb.ID) {
		t.Fatalf("bundle config.json missing custom NetnsPath: %s", string(cfgBytes))
	}
	resolvBytes, err := os.ReadFile(filepath.Join(sbDir, "etc", "resolv.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(resolvBytes)) != "nameserver 10.88.20.1" {
		t.Fatalf("etc/resolv.conf = %q, want nameserver 10.88.20.1", string(resolvBytes))
	}

	if _, err := ctrl.Stop(ctx, sb.ID); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if !slices.Equal(netStub2.teardowns, []string{sb.ID}) {
		t.Fatalf("expected Stop to call TeardownSandbox(%s), got %v", sb.ID, netStub2.teardowns)
	}
	if err := ctrl.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if len(netStub2.reconcile) != 1 || len(netStub2.reconcile[0]) != 0 {
		t.Fatalf("expected Net.Reconcile with empty activeIDs, got %+v", netStub2.reconcile)
	}
}

func TestControllerReconcileDoesNotRaceConcurrentStart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	enteredOverlay := make(chan struct{})
	releaseStart := make(chan struct{})
	h := newControllerTestHarness(t, func(step, _ string) error {
		if step == "start.after_overlay" {
			close(enteredOverlay)
			<-releaseStart
		}
		return nil
	})

	sb, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_rec_race",
		Name:     "rec-race",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}

	startErrCh := make(chan error, 1)
	go func() {
		_, sErr := h.ctrl.Start(ctx, sb.ID)
		startErrCh <- sErr
	}()

	<-enteredOverlay

	recErrCh := make(chan error, 1)
	go func() {
		recErrCh <- h.ctrl.Reconcile(ctx)
	}()

	// Give Reconcile time to run concurrently while Start holds sb's per-sandbox lock.
	time.Sleep(25 * time.Millisecond)
	close(releaseStart)

	if err := <-startErrCh; err != nil {
		t.Fatalf("Start failed during concurrent Reconcile: %v", err)
	}
	if err := <-recErrCh; err != nil {
		t.Fatalf("Reconcile failed: %v", err)
	}

	got, err := h.sbxMgr.Get(ctx, sb.ID)
	if err != nil || got.State != sandbox.StateRunning {
		t.Fatalf("sandbox state after concurrent Start + Reconcile = %+v (err=%v), want running", got, err)
	}
	sbDir, _ := h.sbxMgr.SandboxDir(sb.ID)
	rootfsMount := filepath.Join(sbDir, "rootfs")
	h.mOps.mu.Lock()
	stillMounted := h.mOps.active[rootfsMount]
	h.mOps.mu.Unlock()
	if !stillMounted {
		t.Fatalf("expected overlay rootfs %s to remain mounted after Reconcile", rootfsMount)
	}
}
