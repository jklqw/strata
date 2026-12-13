//go:build integration && linux

package pty_test

import (
	"context"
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
	stratapty "github.com/jklqw/strata/internal/pty"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

func waitTerminalContains(ctx context.Context, sess *client.TerminalSession, needle string) (string, error) {
	var buf strings.Builder
	for {
		ev, err := sess.ReadEvent(ctx)
		if err != nil {
			return buf.String(), err
		}
		if ev.Type == "data" && len(ev.Data) > 0 {
			buf.Write(ev.Data)
			if strings.Contains(buf.String(), needle) {
				return buf.String(), nil
			}
		}
	}
}

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestWebSocketTerminalInteractiveResizeSignalGraceAndCleanupVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-pty-ws-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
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
	cgMgr, err := cgroup.NewManager(cgroup.Options{DataDir: workRoot, Bus: bus})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cgMgr.Close() })
	subPool, err := userns.NewPool(userns.PoolOptions{DB: st, Pool: cfg.Userns.Pool, SandboxesDir: cfg.SandboxesDir()})
	if err != nil {
		t.Fatal(err)
	}
	nftMgr, err := nft.NewManager(nft.Options{Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	netMgr, err := stratanet.NewManager(stratanet.Options{
		Config:       cfg,
		DB:           st,
		SandboxesDir: cfg.SandboxesDir(),
		Policy:       nftMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := netMgr.InitHost(ctx); err != nil {
		t.Fatalf("InitHost: %v", err)
	}
	t.Cleanup(func() { _ = netMgr.Close() })

	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:        cfg,
		DB:            st,
		Registry:      reg,
		Bus:           bus,
		Userns:        subPool,
		IPAM:          netMgr.IPAM(),
		LimitsApplier: cgMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	drv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  runtime.DriverCrun,
		RootDir: cfg.Runtime.Root,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Cgroups:      cgMgr,
		Net:          netMgr,
		Driver:       drv,
		Bus:          bus,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	execSvc, err := strataexec.NewService(strataexec.Options{
		Sandboxes: sbxMgr,
		Runner:    ctrl,
	})
	if err != nil {
		t.Fatal(err)
	}

	ptySvc, err := stratapty.NewService(stratapty.Options{
		Sandboxes:             sbxMgr,
		Runner:                ctrl,
		MaxSessionsPerSandbox: 2,
		DefaultSessionGrace:   30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(ptySvc.CloseSandbox)
	t.Cleanup(func() { _ = ptySvc.Close(context.Background()) })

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
		stratapty.RegisterRoutes(mux, ptySvc)
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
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
		OwnerID:  "u_pty",
		Name:     "pty-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 512, NetEgressKBps: 10000},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() { _, _ = sbxMgr.Delete(context.Background(), sb.ID, true) })

	// Stopped sandbox must return 409 before upgrade.
	if _, err := cli.DialTerminal(ctx, sb.ID, client.TerminalOptions{}); err == nil {
		t.Fatal("expected 409 dialing terminal on stopped sandbox")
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

	// 1. Open interactive /bin/bash terminal as sandbox user alice, check identity & stty resize.
	grace10 := 10
	term1, err := cli.DialTerminal(ctx, sb.ID, client.TerminalOptions{
		Cols:          80,
		Rows:          24,
		SessionGraceS: &grace10,
	})
	if err != nil {
		t.Fatalf("DialTerminal: %v", err)
	}
	sid := term1.SessionID()

	if err := term1.SendData(ctx, []byte("echo USER=$(id -un):$(id -u)\n")); err != nil {
		t.Fatal(err)
	}
	if out, wErr := waitTerminalContains(ctx, term1, "USER=alice:10000"); wErr != nil {
		t.Fatalf("wait USER output failed: %v (got %q)", wErr, out)
	}

	// Resize to 132x43 and verify kernel TIOCSWINSZ updated inside sandbox PTY.
	if err := term1.Resize(ctx, 132, 43); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := term1.SendData(ctx, []byte("stty size\n")); err != nil {
		t.Fatal(err)
	}
	if out, wErr := waitTerminalContains(ctx, term1, "43 132"); wErr != nil {
		t.Fatalf("wait stty size 43 132 failed: %v (got %q)", wErr, out)
	}

	// 2. Start foreground `sleep 30` and cancel via SIGINT without killing the bash shell.
	if err := term1.SendData(ctx, []byte("sleep 30\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := term1.SendSignal(ctx, "SIGINT"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if err := term1.SendData(ctx, []byte("export GRACE_VAL=alive_after_sigint_42\necho AFTER_SIGINT\n")); err != nil {
		t.Fatal(err)
	}
	if out, wErr := waitTerminalContains(ctx, term1, "AFTER_SIGINT"); wErr != nil {
		t.Fatalf("shell died or did not resume after SIGINT: %v (got %q)", wErr, out)
	}

	// Verify last_activity_at was updated.
	gotSB, err := cli.GetSandbox(ctx, sb.ID)
	if err != nil || gotSB.LastActivityAt == nil {
		t.Fatalf("expected LastActivityAt populated, got (%+v, %v)", gotSB, err)
	}

	// 3. Disconnect and reconnect within session_grace_s=10, preserving shell state!
	_ = term1.Close()
	reatt, err := cli.DialTerminal(ctx, sb.ID, client.TerminalOptions{SessionID: sid})
	if err != nil {
		t.Fatalf("reconnect DialTerminal: %v", err)
	}
	if !reatt.Reattached() || reatt.SessionID() != sid {
		t.Fatalf("expected reattached=true same session %s, got %+v", sid, reatt)
	}
	if err := reatt.SendData(ctx, []byte("echo STATE=$GRACE_VAL\n")); err != nil {
		t.Fatal(err)
	}
	if out, wErr := waitTerminalContains(ctx, reatt, "STATE=alive_after_sigint_42"); wErr != nil {
		t.Fatalf("reattached shell lost state: %v (got %q)", wErr, out)
	}

	// 4. Open second concurrent session with session_grace_s=1, verify 3rd session returns 429.
	grace1 := 1
	term2, err := cli.DialTerminal(ctx, sb.ID, client.TerminalOptions{SessionGraceS: &grace1})
	if err != nil {
		t.Fatalf("second DialTerminal: %v", err)
	}
	sid2 := term2.SessionID()

	if _, err := cli.DialTerminal(ctx, sb.ID, client.TerminalOptions{}); err == nil {
		t.Fatal("expected 429 exceeding MaxSessionsPerSandbox=2")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 APIError, got %v", err)
		}
	}

	// 5. Launch `sleep 25` inside term2, disconnect, wait for grace=1s expiry, verify cleanup.
	if err := term2.SendData(ctx, []byte("sleep 25\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	_ = term2.Close()

	expDeadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(expDeadline) {
		if ptySvc.ActiveCount(sb.ID) == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cnt := ptySvc.ActiveCount(sb.ID); cnt != 1 {
		t.Fatalf("expected session2 to expire after grace=1s leaving ActiveCount=1, got %d", cnt)
	}
	if _, err := cli.DialTerminal(ctx, sb.ID, client.TerminalOptions{SessionID: sid2}); err == nil {
		t.Fatal("expected expired session reconnect to fail")
	}

	// Verify no orphaned `sleep 25` remains inside the sandbox.
	psRes, err := cli.Exec(ctx, sb.ID, client.ExecRequest{Cmd: []string{"/bin/ps", "-eo", "args="}})
	if err != nil {
		t.Fatalf("ps exec failed: %v", err)
	}
	if strings.Contains(string(psRes.Stdout), "sleep 25") {
		t.Fatalf("expired PTY session leaked sleep 25 process: %s", psRes.Stdout)
	}

	// Leave reatt open while stopping sandbox -> stop hook must terminate PTY cleanly.
	if _, err := cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}
	_ = reatt.Close()
	if cnt := ptySvc.ActiveCount(sb.ID); cnt != 0 {
		t.Fatalf("expected ActiveCount=0 after sandbox stop, got %d", cnt)
	}

	// Clean up host network resources initialized for this test before leak check.
	_ = netMgr.Close()
}
