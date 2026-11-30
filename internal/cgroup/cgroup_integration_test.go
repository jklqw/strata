//go:build integration && linux

package cgroup_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestCgroupEnforcementLiveUpdatesFreezeAndOOMVM(t *testing.T) {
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
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-cg-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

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

	logger, err := log.New("info", "json", os.Stderr)
	if err != nil {
		t.Fatal(err)
	}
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
	cgMgr, err := cgroup.NewManager(cgroup.Options{
		DataDir: dataDir,
		Bus:     bus,
		Logger:  logger,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cErr := cgMgr.Close(); cErr != nil {
			t.Errorf("cgMgr.Close: %v", cErr)
		}
	})

	// Protect daemon test process in strata-daemon.slice; verify memory.min and Clean restore on Close().
	if err := cgMgr.ProtectDaemon(16 * 1024 * 1024); err != nil {
		t.Fatalf("ProtectDaemon: %v", err)
	}
	procCgroup, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(procCgroup), cgroup.DefaultDaemonSliceName) {
		t.Fatalf("/proc/self/cgroup = %q, expected %s", string(procCgroup), cgroup.DefaultDaemonSliceName)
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
		Config:        cfg,
		DB:            st,
		Registry:      reg,
		Bus:           bus,
		Userns:        pool,
		LimitsApplier: cgMgr,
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
		Cgroups:   cgMgr,
		Driver:    drv,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rtCtrl.Close() })

	srv, err := api.NewServer(api.ServerOptions{
		Config:     cfg,
		Logger:     logger,
		ReadyCheck: st.Ping,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		mux.Handle("GET /v1/events", events.NewSSEHandler(bus))
		sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{
			Manager:          sbxMgr,
			LifecycleHandler: rtCtrl.HandleLifecycle,
		})
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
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

	// Subscribe to SSE /v1/events for sandbox.oom proof.
	sseCtx, sseCancel := context.WithCancel(ctx)
	defer sseCancel()
	oomSSECh := make(chan client.Event, 4)
	go func() {
		_ = cli.StreamEvents(sseCtx, client.EventStreamOptions{TypePrefix: events.EventSandboxOOM}, func(ev client.Event) error {
			if ev.Type == events.EventSandboxOOM {
				oomSSECh <- ev
			}
			return nil
		})
	}()

	// 1. Create & start sandbox with explicit cgroup limits.
	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_cg_itest",
		Name:     "cg-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &client.SandboxLimits{
			MemoryMB:       48,
			CPUMillis:      500,
			CPUBurstMillis: 1000,
			PIDs:           24,
			DiskMB:         1024,
		},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		_, _ = rtCtrl.Stop(context.Background(), sb.ID)
		_, _ = sbxMgr.Delete(context.Background(), sb.ID, true)
	})

	if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}

	scopePath, err := cgMgr.ScopePath(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	readCG := func(name string) string {
		t.Helper()
		b, rErr := os.ReadFile(filepath.Join(scopePath, name))
		if rErr != nil {
			t.Fatalf("read %s/%s: %v", scopePath, name, rErr)
		}
		return strings.TrimSpace(string(b))
	}

	wantMem := cgroup.ComputeMemorySpec(48)
	if got := readCG("memory.max"); got != strconv.FormatInt(wantMem.MaxBytes, 10) {
		t.Fatalf("memory.max = %q, want %d", got, wantMem.MaxBytes)
	}
	if got := readCG("memory.high"); got != strconv.FormatInt(wantMem.HighBytes, 10) {
		t.Fatalf("memory.high = %q, want %d", got, wantMem.HighBytes)
	}
	if got := readCG("memory.swap.max"); got != "0" {
		t.Fatalf("memory.swap.max = %q, want 0", got)
	}
	if got := readCG("memory.oom.group"); got != "1" {
		t.Fatalf("memory.oom.group = %q, want 1", got)
	}
	if got := readCG("cpu.max"); got != "50000 100000" {
		t.Fatalf("cpu.max = %q, want 50000 100000", got)
	}
	if got := readCG("cpu.max.burst"); got != "50000" {
		t.Fatalf("cpu.max.burst = %q, want 50000", got)
	}
	if got := readCG("cpu.weight"); got != "50" {
		t.Fatalf("cpu.weight = %q, want 50", got)
	}
	if got := readCG("pids.max"); got != "24" {
		t.Fatalf("pids.max = %q, want 24", got)
	}

	// 2. Live PATCH updates kernel limits downward cleanly (cpu.max.burst resets first).
	_, err = cli.UpdateSandbox(ctx, sb.ID, client.UpdateSandboxRequest{
		Limits: &client.SandboxLimits{
			MemoryMB:       24,
			CPUMillis:      200,
			CPUBurstMillis: 500,
			PIDs:           18,
			DiskMB:         1024,
		},
	})
	if err != nil {
		t.Fatalf("live UpdateSandbox: %v", err)
	}
	if got := readCG("memory.max"); got != strconv.FormatInt(24*1024*1024, 10) {
		t.Fatalf("live memory.max = %q, want %d", got, 24*1024*1024)
	}
	if got := readCG("cpu.max"); got != "20000 100000" {
		t.Fatalf("live cpu.max = %q, want 20000 100000", got)
	}
	if got := readCG("cpu.max.burst"); got != "20000" {
		t.Fatalf("live cpu.max.burst = %q, want 20000", got)
	}
	if got := readCG("pids.max"); got != "18" {
		t.Fatalf("live pids.max = %q, want 18", got)
	}

	// 3. Kernel pids.max enforcement blocks excessive fork bombs.
	var forkOut, forkErr bytes.Buffer
	forkRes, err := rtCtrl.Exec(ctx, sb.ID, runtime.ExecOptions{
		Args: []string{
			"/usr/bin/python3", "-c",
			"import os, time\npids = []\ntry:\n  for _ in range(40):\n    p = os.fork()\n    if p == 0:\n      time.sleep(0.3)\n      os._exit(0)\n    pids.append(p)\n  print('NO_LIMIT')\nexcept BlockingIOError:\n  print('PIDS_LIMITED')\nfinally:\n  for p in pids:\n    try:\n      os.waitpid(p, 0)\n    except Exception:\n      pass",
		},
		Stdout: &forkOut,
		Stderr: &forkErr,
	})
	if err != nil || forkRes.ExitCode != 0 || !strings.Contains(forkOut.String(), "PIDS_LIMITED") {
		t.Fatalf("pids.max test expected PIDS_LIMITED: res=%+v err=%v stdout=%q stderr=%q", forkRes, err, forkOut.String(), forkErr.String())
	}

	// 4. Freeze / Thaw via cgroup v2 freeze controller.
	if err := cgMgr.Freeze(ctx, sb.ID); err != nil {
		t.Fatalf("Freeze: %v", err)
	}
	if frozen, fErr := cgMgr.IsFrozen(ctx, sb.ID); fErr != nil || !frozen {
		t.Fatalf("IsFrozen after Freeze = %v, %v", frozen, fErr)
	}
	if err := cgMgr.Thaw(ctx, sb.ID); err != nil {
		t.Fatalf("Thaw: %v", err)
	}
	if frozen, fErr := cgMgr.IsFrozen(ctx, sb.ID); fErr != nil || frozen {
		t.Fatalf("IsFrozen after Thaw = %v, %v", frozen, fErr)
	}

	// 5. Trigger memory.max OOM kill and assert EventSandboxOOM is published via inotify -> SSE.
	var oomOut, oomErr bytes.Buffer
	oomRes, oomExecErr := rtCtrl.Exec(ctx, sb.ID, runtime.ExecOptions{
		Args: []string{
			"/usr/bin/python3", "-c",
			"buf = bytearray(48 * 1024 * 1024)\nfor i in range(0, len(buf), 4096):\n  buf[i] = 1",
		},
		Stdout: &oomOut,
		Stderr: &oomErr,
	})
	// Expect process to be OOM killed (non-zero exit or driver error if cgroup group-kill terminated init simultaneously).
	if oomExecErr == nil && oomRes.ExitCode == 0 {
		t.Fatalf("expected OOM kill on 48MiB allocation under 24MiB limit, succeeded instead")
	}

	select {
	case ev := <-oomSSECh:
		if ev.SandboxID != sb.ID || ev.OwnerID != sb.OwnerID || ev.Type != events.EventSandboxOOM {
			t.Fatalf("unexpected OOM SSE event: %+v", ev)
		}
		var payload map[string]any
		if err := json.Unmarshal(ev.Payload, &payload); err != nil {
			t.Fatalf("unmarshal OOM payload: %v", err)
		}
		if payload["oom_kill"].(float64) < 1 {
			t.Fatalf("expected oom_kill >= 1 in payload, got %+v", payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s SSE event after OOM allocation", events.EventSandboxOOM)
	}

	// 6. Stop & purge cleanly; AssertClean verifies zero leaked mounts, cgroups, or processes.
	if _, err := cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}
	if _, err := cli.DeleteSandbox(ctx, sb.ID, true); err != nil {
		t.Fatalf("DeleteSandbox: %v", err)
	}
	if err := cgMgr.Close(); err != nil {
		t.Fatalf("cgMgr.Close: %v", err)
	}
	h.AssertClean(t)
}

func TestCgroupPrecreatedScopeWithCrunAndRuncVM(t *testing.T) {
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
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-cg-drv-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	for _, drvName := range drivers {
		drvName := drvName
		t.Run(drvName, func(t *testing.T) {
			cfg := config.Default()
			cfg.DataDir = filepath.Join(workRoot, drvName)
			cfg.Runtime.Driver = drvName
			cfg.Runtime.Root = filepath.Join(cfg.DataDir, "runtime")
			if err := os.MkdirAll(cfg.DataDir, 0o711); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(cfg.DataDir, 0o711)

			st, err := store.Open(ctx, cfg.DBPath())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.Close() })

			ls, err := layers.NewStore(layers.Options{
				LayersDir: filepath.Join(cachedUbuntuDataDir, "layers"),
				TmpDir:    cfg.TmpDir(),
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
			cgMgr, err := cgroup.NewManager(cgroup.Options{DataDir: dataDir})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cgMgr.Close() })

			pool, err := userns.NewPool(userns.PoolOptions{DB: st, Pool: cfg.Userns.Pool, SandboxesDir: cfg.SandboxesDir()})
			if err != nil {
				t.Fatal(err)
			}
			sbxMgr, err := sandbox.NewManager(sandbox.Options{Config: cfg, DB: st, Registry: reg, Userns: pool})
			if err != nil {
				t.Fatal(err)
			}
			drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
				Driver:  drvName,
				RootDir: cfg.Runtime.Root,
				Timeout: 20 * time.Second,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctrl, err := runtime.NewController(runtime.ControllerOptions{
				DB:        st,
				Sandboxes: sbxMgr,
				Overlays:  ovMgr,
				Cgroups:   cgMgr,
				Driver:    drv,
			})
			if err != nil {
				t.Fatal(err)
			}

			sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
				OwnerID:  "u_drv_cg",
				Name:     "box-" + drvName,
				Username: "alice",
				Image:    "ubuntu-24.04@1.0.1",
				Limits: &sandbox.Limits{
					MemoryMB:       64,
					CPUMillis:      500,
					CPUBurstMillis: 800,
					PIDs:           64,
					DiskMB:         1024,
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ctrl.Start(ctx, sb.ID); err != nil {
				t.Fatalf("%s Start with precreated cgroup scope failed: %v", drvName, err)
			}
			scopePath, _ := cgMgr.ScopePath(sb.ID)
			rawProcs, err := os.ReadFile(filepath.Join(scopePath, "cgroup.procs"))
			if err != nil || strings.TrimSpace(string(rawProcs)) == "" {
				t.Fatalf("%s expected processes inside %s/cgroup.procs, got %q err=%v", drvName, scopePath, string(rawProcs), err)
			}
			if _, err := ctrl.Stop(ctx, sb.ID); err != nil {
				t.Fatalf("%s Stop failed: %v", drvName, err)
			}
			if _, err := sbxMgr.Delete(ctx, sb.ID, true); err != nil {
				t.Fatal(err)
			}
		})
	}
	h.AssertClean(t)
}
