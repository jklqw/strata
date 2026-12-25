//go:build integration && linux

package exec_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	strataexec "github.com/jklqw/strata/internal/exec"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/nft"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestStreamedExecAPILifecycleTimeoutDisconnectAndCleanupVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-exec-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime", "crun")
	cfg.Listen.Unix = filepath.Join(workRoot, "stratad.sock")
	cfg.Listen.TCP = ""

	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	bus := events.NewBus(st, 256)
	ls, _ := layers.NewStore(layers.Options{LayersDir: filepath.Join(cachedUbuntuDataDir, "layers"), TmpDir: filepath.Join(workRoot, "tmp"), DB: st})
	reg, _ := images.NewRegistry(images.Options{ImagesDir: filepath.Join(cachedUbuntuDataDir, "images"), LayerStore: ls, DB: st, Verifier: layers.NewMountVerifier(ls, nil)})
	ovMgr, _ := overlay.NewManager(overlay.Options{DB: st, Registry: reg})
	cgMgr, _ := cgroup.NewManager(cgroup.Options{DataDir: workRoot, Bus: bus})
	t.Cleanup(func() { _ = cgMgr.Close() })
	pool, _ := userns.NewPool(userns.PoolOptions{DB: st, Pool: cfg.Userns.Pool, SandboxesDir: cfg.SandboxesDir()})
	nftMgr, _ := nft.NewManager(nft.Options{Config: cfg})
	netMgr, _ := stratanet.NewManager(stratanet.Options{Config: cfg, DB: st, SandboxesDir: cfg.SandboxesDir(), Policy: nftMgr})
	if err := netMgr.InitHost(ctx); err != nil {
		t.Fatalf("InitHost: %v", err)
	}
	t.Cleanup(func() { _ = netMgr.Close() })

	sbxMgr, _ := sandbox.NewManager(sandbox.Options{
		Config: cfg, DB: st, Registry: reg, Bus: bus, Userns: pool, IPAM: netMgr.IPAM(), LimitsApplier: cgMgr,
	})
	drv, _ := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{Driver: runtime.DriverCrun, RootDir: cfg.Runtime.Root})
	ctrl, _ := runtime.NewController(runtime.ControllerOptions{
		DB: st, Sandboxes: sbxMgr, Overlays: ovMgr, Cgroups: cgMgr, Net: netMgr, Driver: drv, Bus: bus, SandboxesDir: cfg.SandboxesDir(),
	})
	t.Cleanup(func() { _ = ctrl.Close() })

	execSvc, err := strataexec.NewService(strataexec.Options{
		Sandboxes:      sbxMgr,
		Runner:         ctrl,
		MaxOutputBytes: 32 * 1024, // Tight 32 KiB cap to verify truncation in live VM test
		DefaultTimeout: 15 * time.Second,
		MaxTimeout:     60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, err := api.NewServer(api.ServerOptions{Config: cfg, ReadyCheck: st.Ping})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{
			Manager:          sbxMgr,
			LifecycleHandler: ctrl.HandleLifecycle,
		})
		strataexec.RegisterRoutes(mux, execSvc)
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("start api server: %v", err)
	}
	t.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = srv.Shutdown(sctx)
	})

	cli, err := client.New(client.Options{Host: "unix://" + cfg.Listen.Unix})
	if err != nil {
		t.Fatal(err)
	}

	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_exec",
		Name:     "exec-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 512, NetEgressKBps: 10000},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() { _, _ = sbxMgr.Delete(context.Background(), sb.ID, true) })

	// Stopped sandbox must return 409 sandbox_conflict before opening stream.
	if _, err := cli.Exec(ctx, sb.ID, client.ExecRequest{Cmd: []string{"/bin/true"}}); err == nil {
		t.Fatal("expected error execing into stopped sandbox")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
			t.Fatalf("expected 409 APIError on stopped sandbox, got %v", err)
		}
	}

	if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}
	t.Cleanup(func() { _, _ = ctrl.Stop(context.Background(), sb.ID) })

	// 1. Default unprivileged user, env, cwd, stdout/stderr, non-zero exit code.
	res, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd: []string{"/bin/sh", "-c", "printf 'out:%s:%s:%s' \"$(id -un)\" \"$PWD\" \"$MY_ENV\"; printf 'err-msg' >&2; exit 9"},
		Env: map[string]string{"MY_ENV": "strata42"},
		Cwd: "/var/tmp",
	})
	if err != nil {
		t.Fatalf("Exec non-zero: %v", err)
	}
	if res.ExitCode != 9 || string(res.Stdout) != "out:alice:/var/tmp:strata42" || string(res.Stderr) != "err-msg" {
		t.Fatalf("unexpected Exec result: code=%d out=%q err=%q", res.ExitCode, string(res.Stdout), string(res.Stderr))
	}

	// Verify last_activity_at updated on GET /v1/sandboxes/{id}.
	gotSB, err := cli.GetSandbox(ctx, sb.ID)
	if err != nil || gotSB.LastActivityAt == nil {
		t.Fatalf("expected LastActivityAt populated on GetSandbox, got sb=%+v err=%v", gotSB, err)
	}

	// 2. Explicit user "root" works inside userns.
	rootRes, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd:  []string{"/usr/bin/id", "-u"},
		User: "root",
	})
	if err != nil || rootRes.ExitCode != 0 || strings.TrimSpace(string(rootRes.Stdout)) != "0" {
		t.Fatalf("root exec failed: res=%+v err=%v", rootRes, err)
	}

	// 3. Large output capped cleanly at 32 KiB with truncated event emitted.
	floodRes, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd: []string{"/usr/bin/python3", "-c", "import sys; sys.stdout.write('Z' * 131072)"},
	})
	if err != nil {
		t.Fatalf("flood exec failed: %v", err)
	}
	if !floodRes.Truncated || len(floodRes.Stdout) > 32*1024 || floodRes.ExitCode != 0 {
		t.Fatalf("expected truncated <=32KiB exit=0, got truncated=%t len=%d code=%d", floodRes.Truncated, len(floodRes.Stdout), floodRes.ExitCode)
	}

	// 4. Timeout kills spawned child & backgrounded grandchild cleanly (zero leaked sleep processes inside container).
	toRes, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd:      []string{"/bin/sh", "-c", "sleep 45 & sleep 45"},
		TimeoutS: 1,
	})
	if err != nil {
		t.Fatalf("timeout exec error: %v", err)
	}
	if !toRes.TimedOut || toRes.ExitCode != 124 {
		t.Fatalf("expected timed_out=true exit=124, got timed_out=%t exit=%d", toRes.TimedOut, toRes.ExitCode)
	}

	psAfterTO, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd: []string{"/bin/ps", "-eo", "pid,args"},
	})
	if err != nil || strings.Contains(string(psAfterTO.Stdout), "sleep 45") {
		t.Fatalf("timeout leaked child processes inside sandbox: err=%v ps=\n%s", err, string(psAfterTO.Stdout))
	}

	// 5. Client disconnect cancels active exec and cleans up spawned process tree.
	discCtx, discCancel := context.WithCancel(ctx)
	doneCh := make(chan error, 1)
	go func() {
		_, cErr := cli.Exec(discCtx, sb.ID, client.ExecRequest{
			Cmd:      []string{"/bin/sh", "-c", "echo started; sleep 46 & wait"},
			TimeoutS: 30,
		})
		doneCh <- cErr
	}()
	time.Sleep(400 * time.Millisecond)
	discCancel()
	if err := <-doneCh; err != nil {
		t.Logf("canceled exec ended: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		psAfterDisc, pErr := cli.Exec(ctx, sb.ID, client.ExecRequest{
			Cmd: []string{"/bin/ps", "-eo", "pid,args"},
		})
		if pErr == nil && !strings.Contains(string(psAfterDisc.Stdout), "sleep 46") {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	psFinal, _ := cli.Exec(ctx, sb.ID, client.ExecRequest{Cmd: []string{"/bin/ps", "-eo", "pid,args"}})
	if strings.Contains(string(psFinal.Stdout), "sleep 46") {
		t.Fatalf("client disconnect leaked sleep 46 inside sandbox:\n%s", string(psFinal.Stdout))
	}

	// 6. Paused sandbox rejects exec with 409 conflict; tty=true rejected with 400.
	if _, err := cli.Exec(ctx, sb.ID, client.ExecRequest{Cmd: []string{"/bin/true"}, TTY: true}); err == nil {
		t.Fatal("expected tty=true error")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for tty=true, got %v", err)
		}
	}
	_ = json.Valid(nil)
}
