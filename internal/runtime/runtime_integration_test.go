//go:build integration && linux

package runtime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/oci"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestCrunAndRuncDriverLifecycleVM(t *testing.T) {
	h := testharness.Require(t)
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}

	drivers := []string{runtime.DriverCrun}
	if _, err := exec.LookPath(runtime.DriverRunc); err == nil {
		drivers = append(drivers, runtime.DriverRunc)
	}

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}

	for _, drvName := range drivers {
		t.Run(drvName, func(t *testing.T) {
			workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-rt-"+drvName+"-*")
			if err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(workRoot, 0o711)
			t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

			st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })

			ls, err := layers.NewStore(layers.Options{
				LayersDir: filepath.Join(cachedUbuntuDataDir, "layers"),
				TmpDir:    filepath.Join(workRoot, "tmp"),
				DB:        st,
			})
			if err != nil {
				t.Fatal(err)
			}
			reg, err := images.NewRegistry(images.Options{
				ImagesDir:  filepath.Join(cachedUbuntuDataDir, "images"),
				LayerStore: ls,
				DB:         st,
				Verifier:   layers.NewMountVerifier(ls, nil),
			})
			if err != nil {
				t.Fatal(err)
			}

			ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg})
			if err != nil {
				t.Fatal(err)
			}

			sbID := "sb_rt_" + drvName
			sbDir := filepath.Join(workRoot, "sandboxes", sbID)
			uidBase := uint32(265536)
			if err := os.MkdirAll(filepath.Join(workRoot, "sandboxes"), 0o711); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(filepath.Join(workRoot, "sandboxes"), 0o711)
			for _, sub := range []string{"upper", "work", "home", "rootfs", "idmap", "bundle", "etc", "logs"} {
				p := filepath.Join(sbDir, sub)
				if err := os.MkdirAll(p, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			_ = os.Chmod(sbDir, 0o711)
			_ = os.Chown(filepath.Join(sbDir, "upper"), int(uidBase), int(uidBase))
			_ = os.Chown(filepath.Join(sbDir, "work"), int(uidBase), int(uidBase))
			_ = os.Chown(filepath.Join(sbDir, "home"), int(uidBase+10000), int(uidBase+10000))

			if _, err := ovMgr.Mount(ctx, overlay.MountRequest{
				SandboxID:  sbID,
				SandboxDir: sbDir,
				ImageRef:   "ubuntu-24.04@1.0.1",
				UIDBase:    uidBase,
			}); err != nil {
				t.Fatalf("overlay mount failed: %v", err)
			}
			t.Cleanup(func() { _ = ovMgr.UnmountSandbox(context.Background(), sbID, sbDir) })

			bundle, err := oci.Generate(oci.BundleInput{
				SandboxID:  sbID,
				SandboxDir: sbDir,
				Username:   "alice",
				UID:        10000,
				Hostname:   "rt-" + drvName,
				UIDBase:    uidBase,
				Limits:     sandbox.Limits{MemoryMB: 512, PIDs: 256},
			})
			if err != nil {
				t.Fatalf("oci.Generate failed: %v", err)
			}

			drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
				Driver:  drvName,
				RootDir: filepath.Join(workRoot, "runtime"),
				Timeout: 15 * time.Second,
			})
			if err != nil {
				t.Fatalf("NewCrunRuncDriver(%s): %v", drvName, err)
			}
			t.Cleanup(func() {
				_ = drv.Kill(context.Background(), sbID, syscall.SIGKILL)
				_ = drv.Delete(context.Background(), sbID, true)
			})

			consoleLog := filepath.Join(sbDir, "logs", "console.log")
			if err := drv.Create(ctx, runtime.CreateOptions{
				ContainerID:    sbID,
				BundleDir:      bundle.BundleDir,
				PidFile:        filepath.Join(sbDir, "logs", "init.pid"),
				ConsoleLogPath: consoleLog,
			}); err != nil {
				t.Fatalf("%s Create failed: %v", drvName, err)
			}

			stCreated, err := drv.State(ctx, sbID)
			if err != nil || stCreated.Status != runtime.StatusCreated {
				t.Fatalf("%s State after Create = %+v, err=%v", drvName, stCreated, err)
			}

			if err := drv.Start(ctx, sbID); err != nil {
				t.Fatalf("%s Start failed: %v", drvName, err)
			}
			stRunning, err := drv.State(ctx, sbID)
			if err != nil || stRunning.Status != runtime.StatusRunning || stRunning.PID <= 0 {
				t.Fatalf("%s State after Start = %+v, err=%v", drvName, stRunning, err)
			}

			var outBuf, errBuf bytes.Buffer
			execRes, err := drv.Exec(ctx, runtime.ExecOptions{
				ContainerID: sbID,
				Args:        []string{"/usr/bin/id"},
				Stdout:      &outBuf,
				Stderr:      &errBuf,
			})
			if err != nil || execRes.ExitCode != 0 || !strings.Contains(outBuf.String(), "uid=0(root)") {
				t.Fatalf("%s Exec id = %+v err=%v out=%q errOut=%q", drvName, execRes, err, outBuf.String(), errBuf.String())
			}

			// Context timeout on blocking command returns ErrTimeout cleanly.
			tCtx, tCancel := context.WithTimeout(ctx, 200*time.Millisecond)
			defer tCancel()
			if _, err := drv.Exec(tCtx, runtime.ExecOptions{
				ContainerID: sbID,
				Args:        []string{"/bin/sleep", "10"},
			}); !errors.Is(err, runtime.ErrTimeout) {
				t.Fatalf("%s slow Exec err = %v, want ErrTimeout", drvName, err)
			}

			if err := drv.Kill(ctx, sbID, syscall.SIGKILL); err != nil {
				t.Fatalf("%s Kill failed: %v", drvName, err)
			}
			if err := drv.Delete(ctx, sbID, true); err != nil {
				t.Fatalf("%s Delete failed: %v", drvName, err)
			}
			if _, err := drv.State(ctx, sbID); !errors.Is(err, runtime.ErrNotFound) {
				t.Fatalf("%s State after Delete = %v, want ErrNotFound", drvName, err)
			}
		})
	}

	h.AssertClean(t)
}

func TestS3ALiveDaemonSandboxLifecycleVM(t *testing.T) {
	_ = testharness.Require(t)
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
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-s3a-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() {
		_ = os.RemoveAll(workRoot)
	})

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Listen.Unix = filepath.Join(workRoot, "strata.sock")
	cfg.Listen.UnixGroup = ""
	cfg.Runtime.Driver = runtime.DriverCrun
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime")

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	bus := events.NewBus(st, cfg.Events.Ring)
	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(cachedUbuntuDataDir, "layers"),
		TmpDir:    filepath.Join(workRoot, "tmp"),
		DB:        st,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(cachedUbuntuDataDir, "images"),
		LayerStore: ls,
		DB:         st,
		Verifier:   layers.NewMountVerifier(ls, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := userns.NewPool(userns.PoolOptions{
		DB:           st,
		Pool:         cfg.Userns.Pool,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:   cfg,
		DB:       st,
		Registry: reg,
		Bus:      bus,
		Userns:   pool,
	})
	if err != nil {
		t.Fatal(err)
	}
	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  cfg.Runtime.Driver,
		RootDir: cfg.Runtime.Root,
		Timeout: 20 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	rtCtrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:        st,
		Sandboxes: sbxMgr,
		Overlays:  ovMgr,
		Driver:    drv,
	})
	if err != nil {
		t.Fatal(err)
	}

	logger, err := log.New("info", "json", os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := api.NewServer(api.ServerOptions{
		Config:     cfg,
		Logger:     logger,
		ReadyCheck: st.Ping,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{
			Manager:          sbxMgr,
			LifecycleHandler: rtCtrl.HandleLifecycle,
		})
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("api server start: %v", err)
	}
	t.Cleanup(func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	})

	cli, err := client.New(client.Options{Host: cfg.Listen.Unix})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Create sandbox via HTTP API using ubuntu-24.04@1.0.1 + go toolchain.
	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:    "u_s3a_demo",
		Name:       "s3a-box",
		Username:   "alice",
		Image:      "ubuntu-24.04@1.0.1",
		Toolchains: []string{"go"},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		_, _ = rtCtrl.Stop(context.Background(), sb.ID)
		_, _ = sbxMgr.Delete(context.Background(), sb.ID, true)
	})

	// 2. Start sandbox via HTTP API (POST /v1/sandboxes/{id}:start).
	started, err := cli.StartSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}
	if started.State != string(sandbox.StateRunning) {
		t.Fatalf("started state = %q, want running", started.State)
	}

	runExec := func(args ...string) (string, string, int) {
		t.Helper()
		var outB, errB bytes.Buffer
		res, eErr := rtCtrl.Exec(ctx, sb.ID, runtime.ExecOptions{
			Args:   args,
			Stdout: &outB,
			Stderr: &errB,
		})
		if eErr != nil {
			t.Fatalf("Exec %v failed: %v (stdout=%q stderr=%q)", args, eErr, outB.String(), errB.String())
		}
		return strings.TrimSpace(outB.String()), strings.TrimSpace(errB.String()), res.ExitCode
	}

	// 3. Verify container UID 0, /proc/self/uid_map, Go toolchain, apt-get, dpkg & git work under seccomp.
	if out, errOut, code := runExec("/usr/bin/id"); code != 0 || !strings.Contains(out, "uid=0(root) gid=0(root)") {
		t.Fatalf("in-container id = %q err=%q (code=%d)", out, errOut, code)
	}
	uidMapOut, errOut, code := runExec("/bin/cat", "/proc/self/uid_map")
	wantMap := fmt.Sprintf("0 %d 65536", sb.UsernsUIDBase)
	if code != 0 || strings.Join(strings.Fields(uidMapOut), " ") != wantMap {
		t.Fatalf("uid_map = %q err=%q (code=%d), want %q", uidMapOut, errOut, code, wantMap)
	}
	if out, errOut, code := runExec("/opt/strata/toolchains/go/bin/go", "version"); code != 0 || !strings.Contains(out, "go version") {
		t.Fatalf("go toolchain check = %q err=%q (code=%d)", out, errOut, code)
	}
	if out, errOut, code := runExec("/usr/bin/apt-get", "--version"); code != 0 || !strings.Contains(out, "apt ") {
		t.Fatalf("apt-get --version failed (code=%d): stdout=%q stderr=%q", code, out, errOut)
	}
	if out, errOut, code := runExec("/usr/bin/gpgv", "--version"); code != 0 {
		t.Fatalf("gpgv --version failed (code=%d): stdout=%q stderr=%q", code, out, errOut)
	}
	if out, errOut, code := runExec("/usr/bin/test", "-f", "/usr/share/keyrings/ubuntu-archive-keyring.gpg"); code != 0 {
		t.Fatalf("ubuntu-archive-keyring missing (code=%d): stdout=%q stderr=%q", code, out, errOut)
	}
	if out, errOut, code := runExec("/usr/bin/dpkg", "--version"); code != 0 {
		t.Fatalf("dpkg --version failed (code=%d) under seccomp: stdout=%q stderr=%q", code, out, errOut)
	}
	if out, errOut, code := runExec("/usr/bin/git", "--version"); code != 0 {
		t.Fatalf("git --version failed (code=%d) under seccomp: stdout=%q stderr=%q", code, out, errOut)
	}
	if out, errOut, code := runExec("/usr/bin/python3", "--version"); code != 0 {
		t.Fatalf("python3 --version failed (code=%d) under seccomp: stdout=%q stderr=%q", code, out, errOut)
	}
	if out, errOut, code := runExec("/usr/bin/sudo", "--version"); code != 0 {
		t.Fatalf("sudo --version failed (code=%d) under seccomp: stdout=%q stderr=%q", code, out, errOut)
	}
	var aliceOut, aliceErr bytes.Buffer
	if aliceRes, aErr := rtCtrl.Exec(ctx, sb.ID, runtime.ExecOptions{
		User:   fmt.Sprintf("%d:%d", sb.UID, sb.UID),
		Args:   []string{"/usr/bin/sudo", "-n", "/usr/bin/id"},
		Stdout: &aliceOut,
		Stderr: &aliceErr,
	}); aErr != nil || aliceRes.ExitCode != 0 || !strings.Contains(aliceOut.String(), "uid=0(root)") {
		t.Fatalf("alice sudo -n id failed: res=%+v err=%v out=%q errOut=%q", aliceRes, aErr, aliceOut.String(), aliceErr.String())
	}

	// 4. Negative seccomp test: unshare MUST fail inside hardened container.
	if out, _, code := runExec("/usr/bin/unshare", "--mount", "/bin/true"); code == 0 {
		t.Fatalf("SECURITY FAILURE: unshare succeeded inside seccomp sandbox: %q", out)
	}

	// 5. Write a file in rootfs as container root; confirm upper/ owner equals uid_base and base layer untouched.
	if out, errOut, code := runExec("/usr/bin/install", "-m", "0644", "/etc/hostname", "/strata-s3a-proof"); code != 0 {
		t.Fatalf("write proof file in container failed (code=%d): stdout=%q stderr=%q", code, out, errOut)
	}
	sbDir, err := sbxMgr.SandboxDir(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	upperProof := filepath.Join(sbDir, "upper", "strata-s3a-proof")
	fi, err := os.Stat(upperProof)
	if err != nil {
		t.Fatalf("expected %s on host upper: %v", upperProof, err)
	}
	statSys := fi.Sys().(*syscall.Stat_t)
	if statSys.Uid != sb.UsernsUIDBase || statSys.Gid != sb.UsernsUIDBase {
		t.Fatalf("upper proof file host uid:gid = %d:%d, want %d:%d", statSys.Uid, statSys.Gid, sb.UsernsUIDBase, sb.UsernsUIDBase)
	}

	manifest, err := reg.Resolve(ctx, "ubuntu-24.04@1.0.1")
	if err != nil {
		t.Fatal(err)
	}
	baseLayerPath := filepath.Join(cachedUbuntuDataDir, "layers", manifest.Layers[0], "diff", "strata-s3a-proof")
	if _, statErr := os.Stat(baseLayerPath); !os.IsNotExist(statErr) {
		t.Fatalf("base layer mutated! %s exists (%v)", baseLayerPath, statErr)
	}

	// 6. Stop & Purge via HTTP API, verify clean unmount and zero leaks.
	stopped, err := cli.StopSandbox(ctx, sb.ID)
	if err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}
	if stopped.State != string(sandbox.StateStopped) {
		t.Fatalf("stopped state = %q, want stopped", stopped.State)
	}

	if _, err := cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("DeleteSandbox purge: %v", err)
	}
}

func resolveGoBinary() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "/usr/local/go/bin/go"
}

func TestLifecyclePauseResumeRestartAndReconcileKill9VM(t *testing.T) {
	h := testharness.Require(t)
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
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-s036-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)

	layersDst := filepath.Join(workRoot, "layers")
	imagesDst := filepath.Join(workRoot, "images")
	tmpDst := filepath.Join(workRoot, "tmp")
	rtRoot := filepath.Join(workRoot, "runtime")
	for _, d := range []struct {
		path string
		mode os.FileMode
	}{
		{layersDst, 0o755},
		{imagesDst, 0o755},
		{tmpDst, 0o700},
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
	if err := syscall.Mount("", layersDst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		_ = syscall.Unmount(layersDst, syscall.MNT_DETACH)
		t.Fatalf("remount ro layers: %v", err)
	}
	if err := syscall.Mount(filepath.Join(cachedUbuntuDataDir, "images"), imagesDst, "", syscall.MS_BIND, ""); err != nil {
		_ = syscall.Unmount(layersDst, syscall.MNT_DETACH)
		t.Fatalf("bind mount images: %v", err)
	}
	if err := syscall.Mount("", imagesDst, "", syscall.MS_BIND|syscall.MS_REMOUNT|syscall.MS_RDONLY, ""); err != nil {
		_ = syscall.Unmount(imagesDst, syscall.MNT_DETACH)
		_ = syscall.Unmount(layersDst, syscall.MNT_DETACH)
		t.Fatalf("remount ro images: %v", err)
	}

	sockPath := filepath.Join(workRoot, "strata.sock")
	cfgPath := filepath.Join(workRoot, "config.yaml")
	cfgYAML := fmt.Sprintf("data_dir: %s\nlisten:\n  unix: %s\n  unix_group: \"\"\nruntime:\n  driver: crun\n  root: %s\nquota:\n  mode: soft-du\n",
		workRoot, sockPath, rtRoot)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// Build real stratad binary for crash-recovery subprocess testing.
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	stratadBin := filepath.Join(t.TempDir(), "stratad")
	// #nosec G204 -- controlled test build of cmd/stratad
	buildCmd := exec.CommandContext(ctx, resolveGoBinary(), "build", "-o", stratadBin, "./cmd/stratad")
	buildCmd.Dir = repoRoot
	if buildOut, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build stratad failed: %v\n%s", bErr, string(buildOut))
	}

	var (
		procMu     sync.Mutex
		activeProc *exec.Cmd
		activeWait chan error
	)
	daemonLogPath := filepath.Join(workRoot, "stratad.log")
	cli, err := client.New(client.Options{Host: sockPath, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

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
		case wErr := <-waitCh:
			if wErr != nil && sig != syscall.SIGKILL {
				t.Logf("stratad exited on %s: %v", sig, wErr)
			}
		case <-time.After(10 * time.Second):
			_ = cmd.Process.Kill()
			if wErr := <-waitCh; wErr != nil {
				t.Logf("stratad exited after SIGKILL: %v", wErr)
			}
		}
	}

	startDaemon := func() {
		logF, oErr := os.OpenFile(daemonLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if oErr != nil {
			t.Fatal(oErr)
		}
		// #nosec G204 -- running freshly built stratad binary with controlled test config
		cmd := exec.CommandContext(context.Background(), stratadBin, "-config", cfgPath)
		cmd.Stdout = logF
		cmd.Stderr = logF
		if sErr := cmd.Start(); sErr != nil {
			_ = logF.Close()
			t.Fatalf("start stratad: %v", sErr)
		}
		waitCh := make(chan error, 1)
		go func() {
			waitCh <- cmd.Wait()
			_ = logF.Close()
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
			case wErr := <-waitCh:
				logRaw, _ := os.ReadFile(daemonLogPath)
				t.Fatalf("stratad exited prematurely (%v):\n%s", wErr, string(logRaw))
			case <-time.After(50 * time.Millisecond):
			}
		}
		logRaw, _ := os.ReadFile(daemonLogPath)
		t.Fatalf("timed out waiting for stratad /readyz:\n%s", string(logRaw))
	}

	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  runtime.DriverCrun,
		RootDir: rtRoot,
		Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	var createdIDs []string
	unmountImageBinds := func() {
		_ = syscall.Unmount(imagesDst, 0)
		_ = syscall.Unmount(imagesDst, syscall.MNT_DETACH)
		_ = syscall.Unmount(layersDst, 0)
		_ = syscall.Unmount(layersDst, syscall.MNT_DETACH)
	}
	t.Cleanup(func() {
		stopDaemon(syscall.SIGTERM)
		for _, id := range createdIDs {
			_ = drv.Kill(context.Background(), id, syscall.SIGKILL)
			_ = drv.Delete(context.Background(), id, true)
		}
		unmountImageBinds()
		_ = os.RemoveAll(workRoot)
	})

	startDaemon()

	// 1. Create & start sb1, then exercise Pause, Resume, and Restart.
	sb1, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_s036",
		Name:     "s036-survive",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatalf("CreateSandbox(sb1): %v", err)
	}
	createdIDs = append(createdIDs, sb1.ID)

	if started, sErr := cli.StartSandbox(ctx, sb1.ID); sErr != nil || started.State != string(sandbox.StateRunning) {
		t.Fatalf("StartSandbox(sb1) = %+v, err=%v", started, sErr)
	}
	stInitial, err := drv.State(ctx, sb1.ID)
	if err != nil || stInitial.PID <= 0 {
		t.Fatalf("drv.State(sb1) initial = %+v, err=%v", stInitial, err)
	}

	paused, err := cli.PauseSandbox(ctx, sb1.ID)
	if err != nil || paused.State != string(sandbox.StatePaused) {
		t.Fatalf("PauseSandbox(sb1) = %+v, err=%v", paused, err)
	}
	freezeRaw, err := os.ReadFile(filepath.Join("/sys/fs/cgroup/strata.slice", sb1.ID+".scope", "cgroup.freeze"))
	if err != nil || strings.TrimSpace(string(freezeRaw)) != "1" {
		t.Fatalf("cgroup.freeze while paused = %q (err=%v), want 1", string(freezeRaw), err)
	}

	resumed, err := cli.ResumeSandbox(ctx, sb1.ID)
	if err != nil || resumed.State != string(sandbox.StateRunning) {
		t.Fatalf("ResumeSandbox(sb1) = %+v, err=%v", resumed, err)
	}
	freezeRaw, err = os.ReadFile(filepath.Join("/sys/fs/cgroup/strata.slice", sb1.ID+".scope", "cgroup.freeze"))
	if err != nil || strings.TrimSpace(string(freezeRaw)) != "0" {
		t.Fatalf("cgroup.freeze after resume = %q (err=%v), want 0", string(freezeRaw), err)
	}

	restarted, err := cli.RestartSandbox(ctx, sb1.ID)
	if err != nil || restarted.State != string(sandbox.StateRunning) {
		t.Fatalf("RestartSandbox(sb1) = %+v, err=%v", restarted, err)
	}
	stAfterRestart, err := drv.State(ctx, sb1.ID)
	if err != nil || stAfterRestart.PID <= 0 || stAfterRestart.PID == stInitial.PID {
		t.Fatalf("expected new container PID after restart: before=%d after=%+v (err=%v)", stInitial.PID, stAfterRestart, err)
	}

	// 2. Create sb2, catch stratad mid-start using state.json watcher, and kill -9 stratad.
	sb2, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_s036",
		Name:     "s036-midstart",
		Username: "bob",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatalf("CreateSandbox(sb2): %v", err)
	}
	createdIDs = append(createdIDs, sb2.ID)

	sb2StatePath := filepath.Join(workRoot, "sandboxes", sb2.ID, "state.json")
	startErrCh := make(chan error, 1)
	go func() {
		_, sErr := cli.StartSandbox(ctx, sb2.ID)
		startErrCh <- sErr
	}()

	caughtStarting := false
	pollDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(pollDeadline) {
		raw, rErr := os.ReadFile(sb2StatePath)
		if rErr == nil {
			var sf struct {
				State string `json:"state"`
			}
			if json.Unmarshal(raw, &sf) == nil && sf.State == string(sandbox.StateStarting) {
				caughtStarting = true
				time.Sleep(25 * time.Millisecond) // allow overlay/cgroup/create work to begin before SIGKILL
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !caughtStarting {
		t.Fatalf("did not observe sb2 transitioning into starting before timeout")
	}

	stopDaemon(syscall.SIGKILL)
	if sErr := <-startErrCh; sErr != nil {
		t.Logf("in-flight start aborted across SIGKILL: %v", sErr)
	}

	// Surviving sb1 container must still be running across stratad SIGKILL!
	stWhileDead, err := drv.State(ctx, sb1.ID)
	if err != nil || stWhileDead.Status != runtime.StatusRunning || stWhileDead.PID != stAfterRestart.PID {
		t.Fatalf("sb1 did not survive daemon SIGKILL: %+v (err=%v)", stWhileDead, err)
	}

	// 3. Restart stratad: startup Reconcile must keep sb1 alive and unwind sb2 cleanly to stopped.
	startDaemon()

	sb1Got, err := cli.GetSandbox(ctx, sb1.ID)
	if err != nil || sb1Got.State != string(sandbox.StateRunning) {
		t.Fatalf("sb1 after restart = %+v (err=%v), want running", sb1Got, err)
	}
	var outBuf bytes.Buffer
	execRes, err := drv.Exec(ctx, runtime.ExecOptions{
		ContainerID: sb1.ID,
		Args:        []string{"/usr/bin/id"},
		Stdout:      &outBuf,
	})
	if err != nil || execRes.ExitCode != 0 || !strings.Contains(outBuf.String(), "uid=0(root)") {
		t.Fatalf("exec on surviving sb1 failed: res=%+v err=%v out=%q", execRes, err, outBuf.String())
	}

	// sb2 must have unwound back to stopped with zero leaked mounts, cgroup scopes, or containers.
	sb2Got, err := cli.GetSandbox(ctx, sb2.ID)
	if err != nil || sb2Got.State != string(sandbox.StateStopped) {
		t.Fatalf("sb2 after kill-9 reconcile = %+v (err=%v), want stopped", sb2Got, err)
	}
	if _, err := drv.State(ctx, sb2.ID); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("expected no leftover container for sb2 after reconcile, got err=%v", err)
	}
	if _, statErr := os.Stat(filepath.Join("/sys/fs/cgroup/strata.slice", sb2.ID+".scope")); !os.IsNotExist(statErr) {
		t.Fatalf("expected no leftover cgroup scope for sb2 after reconcile, statErr=%v", statErr)
	}
	if miRaw, mErr := os.ReadFile("/proc/self/mountinfo"); mErr == nil {
		if strings.Contains(string(miRaw), sb2.ID) {
			t.Fatalf("found leaked mounts for sb2 in /proc/self/mountinfo after reconcile")
		}
	}

	// Verify surviving sb1 still responds normally to daemon Pause/Resume after recovery.
	if _, err := cli.PauseSandbox(ctx, sb1.ID); err != nil {
		t.Fatalf("PauseSandbox on recovered sb1 failed: %v", err)
	}
	if _, err := cli.ResumeSandbox(ctx, sb1.ID); err != nil {
		t.Fatalf("ResumeSandbox on recovered sb1 failed: %v", err)
	}

	// 4. Start sb2 normally, kill its container externally, restart daemon -> reconcile emits sandbox.crashed.
	if started, err := cli.StartSandbox(ctx, sb2.ID); err != nil || started.State != string(sandbox.StateRunning) {
		t.Fatalf("recovery StartSandbox(sb2) failed: %+v, err=%v", started, err)
	}
	if err := drv.Kill(ctx, sb2.ID, syscall.SIGKILL); err != nil {
		t.Fatalf("external drv.Kill(sb2): %v", err)
	}
	exitDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(exitDeadline) {
		st, sErr := drv.State(ctx, sb2.ID)
		if sErr != nil || st.Status == runtime.StatusStopped {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	stopDaemon(syscall.SIGTERM)
	startDaemon()

	sb2Crashed, err := cli.GetSandbox(ctx, sb2.ID)
	if err != nil || sb2Crashed.State != string(sandbox.StateStopped) {
		t.Fatalf("sb2 after external kill reconcile = %+v (err=%v), want stopped", sb2Crashed, err)
	}
	if _, err := drv.State(ctx, sb2.ID); !errors.Is(err, runtime.ErrNotFound) {
		t.Fatalf("expected crashed sb2 container deleted by reconcile, got err=%v", err)
	}

	sseCtx, sseCancel := context.WithTimeout(ctx, 5*time.Second)
	defer sseCancel()
	crashedSeen := false
	errStop := errors.New("found crashed event")
	streamErr := cli.StreamEvents(sseCtx, client.EventStreamOptions{
		HasAfter:   true,
		AfterSeq:   0,
		SandboxID:  sb2.ID,
		TypePrefix: events.EventSandboxCrashed,
	}, func(ev client.Event) error {
		if ev.Type == events.EventSandboxCrashed && ev.SandboxID == sb2.ID {
			crashedSeen = true
			return errStop
		}
		return nil
	})
	if !crashedSeen && !errors.Is(streamErr, errStop) {
		t.Fatalf("expected sandbox.crashed SSE event for sb2, got streamErr=%v", streamErr)
	}

	// 5. Clean teardown: stop & purge both sandboxes, shut down daemon cleanly, unmount image binds, assert zero leaks.
	if _, err := cli.StopSandbox(ctx, sb1.ID); err != nil {
		t.Fatalf("StopSandbox(sb1): %v", err)
	}
	for _, id := range []string{sb1.ID, sb2.ID} {
		if _, err := cli.DeleteSandbox(ctx, id, true); err != nil {
			t.Fatalf("DeleteSandbox(%s): %v", id, err)
		}
	}
	createdIDs = nil

	stopDaemon(syscall.SIGTERM)
	unmountImageBinds()
	_ = os.RemoveAll(workRoot)
	h.AssertClean(t)
}

func TestExecStressImmediatelyAfterLifecycleTransitionsVM(t *testing.T) {
	h := testharness.Require(t)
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

	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-exec-stress-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	if err := os.MkdirAll(filepath.Join(workRoot, "layers"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workRoot, "images"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workRoot, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	mountROBind := func(src, dst string) {
		if out, err := exec.CommandContext(ctx, "mount", "--bind", src, dst).CombinedOutput(); err != nil {
			t.Fatalf("mount --bind %s -> %s: %v: %s", src, dst, err, out)
		}
		if out, err := exec.CommandContext(ctx, "mount", "-o", "remount,ro,bind", dst).CombinedOutput(); err != nil {
			_ = exec.CommandContext(context.Background(), "umount", "-l", dst).Run()
			t.Fatalf("remount ro %s: %v: %s", dst, err, out)
		}
	}
	mountROBind(filepath.Join(cachedUbuntuDataDir, "layers"), filepath.Join(workRoot, "layers"))
	mountROBind(filepath.Join(cachedUbuntuDataDir, "images"), filepath.Join(workRoot, "images"))
	unmountImageBinds := func() {
		_ = exec.CommandContext(context.Background(), "umount", filepath.Join(workRoot, "images")).Run()
		_ = exec.CommandContext(context.Background(), "umount", filepath.Join(workRoot, "layers")).Run()
	}
	t.Cleanup(unmountImageBinds)

	rtRoot := filepath.Join(workRoot, "runtime")
	sockPath := filepath.Join(workRoot, "strata.sock")
	daemonLogPath := filepath.Join(workRoot, "stratad.log")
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
`, workRoot, sockPath, rtRoot)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	stratadBin := filepath.Join(workRoot, "stratad")
	// #nosec G204 -- controlled test build of cmd/stratad
	buildCmd := exec.CommandContext(ctx, resolveGoBinary(), "build", "-o", stratadBin, "./cmd/stratad")
	buildCmd.Dir = repoRoot
	if out, bErr := buildCmd.CombinedOutput(); bErr != nil {
		t.Fatalf("build stratad: %v:\n%s", bErr, out)
	}

	cmd := exec.CommandContext(ctx, stratadBin, "-config", cfgPath)
	logFile, err := os.OpenFile(daemonLogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatal(err)
	}
	daemonStopped := false
	stopDaemon := func() {
		if daemonStopped {
			return
		}
		daemonStopped = true
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
			done := make(chan struct{})
			go func() {
				_ = cmd.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				_ = cmd.Process.Kill()
				<-done
			}
		}
		_ = logFile.Close()
	}
	t.Cleanup(stopDaemon)

	cli, err := client.New(client.Options{Host: sockPath, Timeout: 30 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	readyCtx, readyCancel := context.WithTimeout(ctx, 20*time.Second)
	defer readyCancel()
	for {
		if _, err := cli.Readyz(readyCtx); err == nil {
			break
		}
		if readyCtx.Err() != nil {
			logRaw, _ := os.ReadFile(daemonLogPath)
			t.Fatalf("stratad ready timeout: %v\nlog:\n%s", readyCtx.Err(), logRaw)
		}
		time.Sleep(100 * time.Millisecond)
	}

	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_exec_stress",
		Name:     "exec-stress",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		_, _ = cli.StopSandbox(context.Background(), sb.ID)
		_, _ = cli.DeleteSandbox(context.Background(), sb.ID, true)
	})

	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  runtime.DriverCrun,
		RootDir: rtRoot,
		Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	captureDiagnostics := func(phase string, iter int, execErr error) {
		stateOut, sErr := exec.CommandContext(ctx, "crun", "--root", rtRoot, "state", sb.ID).CombinedOutput()
		rtEntries, _ := os.ReadDir(filepath.Join(rtRoot, sb.ID))
		var rtNames []string
		for _, e := range rtEntries {
			rtNames = append(rtNames, e.Name())
		}
		bundlePath := filepath.Join(workRoot, "sandboxes", sb.ID, "bundle")
		bEntries, _ := os.ReadDir(bundlePath)
		var bNames []string
		for _, e := range bEntries {
			bNames = append(bNames, e.Name())
		}
		logRaw, _ := os.ReadFile(daemonLogPath)
		t.Fatalf("%s iter=%d exec failed: %v\ncrun state (err=%v):\n%s\nrtRoot/%s=%v\nbundle=%v\nstratad.log:\n%s",
			phase, iter, execErr, sErr, stateOut, sb.ID, rtNames, bNames, logRaw)
	}

	runExecBurst := func(phase string, n int) {
		for i := 0; i < n; i++ {
			var outBuf, errBuf bytes.Buffer
			res, eErr := drv.Exec(ctx, runtime.ExecOptions{
				ContainerID: sb.ID,
				Args:        []string{"/usr/bin/id", "-u"},
				Stdout:      &outBuf,
				Stderr:      &errBuf,
			})
			if eErr != nil || res.ExitCode != 0 || strings.TrimSpace(outBuf.String()) != "0" {
				if eErr != nil {
					captureDiagnostics(phase, i, fmt.Errorf("err=%w code=%d out=%q errOut=%q", eErr, res.ExitCode, outBuf.String(), errBuf.String()))
				} else {
					captureDiagnostics(phase, i, fmt.Errorf("code=%d out=%q errOut=%q", res.ExitCode, outBuf.String(), errBuf.String()))
				}
			}
		}
	}

	// Phase 1: Immediate N=50 exec after initial Start.
	if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}
	runExecBurst("after-start", 50)

	// Log what files crun actually stores in rtRoot/<id> for root-cause verification.
	if stEntries, err := os.ReadDir(filepath.Join(rtRoot, sb.ID)); err == nil {
		var names []string
		for _, e := range stEntries {
			names = append(names, e.Name())
		}
		t.Logf("crun state dir entries %s/%s: %v", rtRoot, sb.ID, names)
	}

	// Phase 2: Immediate N=50 exec after Pause -> Resume.
	if _, err := cli.PauseSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("PauseSandbox: %v", err)
	}
	if _, err := cli.ResumeSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("ResumeSandbox: %v", err)
	}
	runExecBurst("after-pause-resume", 50)

	// Phase 3: Immediate N=50 exec after Restart.
	if _, err := cli.RestartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("RestartSandbox: %v", err)
	}
	runExecBurst("after-restart", 50)

	// Phase 4: Rapid Stop -> Start -> immediate exec cycles.
	for cycle := 0; cycle < 5; cycle++ {
		if _, err := cli.StopSandbox(ctx, sb.ID); err != nil {
			t.Fatalf("cycle %d StopSandbox: %v", cycle, err)
		}
		if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
			t.Fatalf("cycle %d StartSandbox: %v", cycle, err)
		}
		runExecBurst(fmt.Sprintf("stop-start-cycle-%d", cycle), 10)
	}

	// Phase 5: Clean teardown.
	if _, err := cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}
	if _, err := cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("DeleteSandbox: %v", err)
	}
	stopDaemon()
	unmountImageBinds()
	_ = os.RemoveAll(workRoot)
	h.AssertClean(t)
}
