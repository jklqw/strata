//go:build integration && linux

package logs_test

import (
	"context"
	"fmt"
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
	stratalog "github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/logs"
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

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestConsoleLogsAndExecAuditVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-logs-*")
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

	aud, err := logs.NewAuditStore(st)
	if err != nil {
		t.Fatal(err)
	}
	execSvc, err := strataexec.NewService(strataexec.Options{
		Sandboxes: sbxMgr,
		Runner:    ctrl,
		Audit:     aud,
	})
	if err != nil {
		t.Fatal(err)
	}
	ptySvc, err := stratapty.NewService(stratapty.Options{
		Sandboxes: sbxMgr,
		Runner:    ctrl,
		Audit:     aud,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(ptySvc.CloseSandbox)
	t.Cleanup(func() { _ = ptySvc.Close(context.Background()) })

	logsSvc, err := logs.NewService(logs.Options{
		SandboxesDir:   cfg.SandboxesDir(),
		Sandboxes:      sbxMgr,
		Audit:          aud,
		IngestInterval: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctrl.RegisterStopHook(logsSvc.OnSandboxStop)
	logsSvc.StartLoop(ctx)
	t.Cleanup(func() { _ = logsSvc.Close() })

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
		logs.RegisterRoutes(mux, logsSvc)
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
		OwnerID:  "u_logs_it",
		Name:     "logs-it",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits:   &client.SandboxLimits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 512, NetEgressKBps: 10000},
	})
	if err != nil {
		t.Fatalf("CreateSandbox: %v", err)
	}
	t.Cleanup(func() {
		cCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = ctrl.Stop(cCtx, sb.ID)
		_, _ = sbxMgr.Delete(cCtx, sb.ID, true)
	})

	if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}

	// Write a secret-bearing line to PID 1 console stdout (/proc/1/fd/1) using append so we do not truncate init output.
	res, err := cli.Exec(ctx, sb.ID, client.ExecRequest{
		Cmd:  []string{"/bin/sh", "-c", "echo 'vm_console_token=VM_SECRET_VALUE_999' >> /proc/1/fd/1"},
		Env:  map[string]string{"MY_API_SECRET": "SHOULD_NOT_BE_IN_AUDIT"},
		User: "root",
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("exec write to PID 1 console failed: res=%+v err=%v", res, err)
	}

	// Open and exit a PTY terminal session so both exec and terminal audit rows are created.
	termSess, err := cli.DialTerminal(ctx, sb.ID, client.TerminalOptions{
		Cmd: []string{"/bin/sh", "-c", "echo TTY_OK"},
	})
	if err != nil {
		t.Fatalf("DialTerminal: %v", err)
	}
	for {
		ev, rErr := termSess.ReadEvent(ctx)
		if rErr != nil {
			t.Fatalf("ReadEvent before exit: %v", rErr)
		}
		if ev.Type == "exit" {
			break
		}
	}
	_ = termSess.Close()

	// Verify redacted console output is queryable over GET /v1/sandboxes/{id}/logs.
	deadline := time.Now().Add(5 * time.Second)
	var sawRedactedConsole bool
	for time.Now().Before(deadline) {
		resp, lErr := cli.GetSandboxLogs(ctx, sb.ID, client.LogsOptions{})
		if lErr == nil {
			for _, ent := range resp.Entries {
				if strings.Contains(ent.Line, "VM_SECRET_VALUE_999") {
					t.Fatalf("console log leaked secret value: %q", ent.Line)
				}
				if strings.Contains(ent.Line, fmt.Sprintf("vm_console_token=%s", stratalog.RedactedValue)) {
					sawRedactedConsole = true
				}
			}
		}
		if sawRedactedConsole {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !sawRedactedConsole {
		t.Fatalf("expected redacted console line from PID 1 stdout via GET /logs")
	}

	// Verify SQLite exec_audit captured both exec and terminal calls with Unix PeerIdentity Who & zero secrets.
	audDeadline := time.Now().Add(3 * time.Second)
	var auditRows []logs.AuditEntry
	for time.Now().Before(audDeadline) {
		rows, aErr := aud.ListExecAudit(ctx, sb.ID, 10)
		if aErr == nil && len(rows) >= 2 {
			auditRows = rows
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(auditRows) < 2 {
		t.Fatalf("expected at least 2 audit rows (exec + terminal), got %d", len(auditRows))
	}
	var hasExec, hasTerm bool
	for _, r := range auditRows {
		if r.Kind == "exec" {
			hasExec = true
		}
		if r.Kind == "terminal" {
			hasTerm = true
		}
		if !strings.Contains(r.Who, "uid=") {
			t.Fatalf("expected uid=... Who on Unix socket audit row, got %+v", r)
		}
		if strings.Contains(r.Argv0, "SHOULD_NOT_BE_IN_AUDIT") || strings.Contains(r.Argv0, "VM_SECRET_VALUE_999") {
			t.Fatalf("audit leaked secret into argv0: %+v", r)
		}
	}
	if !hasExec || !hasTerm {
		t.Fatalf("expected both exec and terminal audit rows, got %+v", auditRows)
	}
}
