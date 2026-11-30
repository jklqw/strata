//go:build integration && linux

package runtime_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
		drvName := drvName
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
	h.AssertClean(t)
}
