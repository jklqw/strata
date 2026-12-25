//go:build integration && linux

package ports_test

import (
	"context"
	"fmt"
	"io"
	"net"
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
	strataports "github.com/jklqw/strata/internal/ports"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
	"github.com/jklqw/strata/pkg/client"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

func TestPortDiscoveryAndTunnelVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-ports-*")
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
	pool, err := userns.NewPool(userns.PoolOptions{
		DB:           st,
		Pool:         config.UsernsPoolConfig{Base: 280000, Size: 65536, Count: 16},
		SandboxesDir: cfg.SandboxesDir(),
	})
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
		Userns:        pool,
		IPAM:          netMgr.IPAM(),
		LimitsApplier: cgMgr,
	})
	if err != nil {
		t.Fatal(err)
	}
	rtDrv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver:  "crun",
		RootDir: cfg.Runtime.Root,
	})
	if err != nil {
		t.Fatal(err)
	}
	rtCtrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Cgroups:      cgMgr,
		Net:          netMgr,
		Driver:       rtDrv,
		Bus:          bus,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rtCtrl.Close() })

	execSvc, err := strataexec.NewService(strataexec.Options{Sandboxes: sbxMgr, Runner: rtCtrl})
	if err != nil {
		t.Fatal(err)
	}
	portsSvc, err := strataports.NewService(strataports.Options{
		Sandboxes:        sbxMgr,
		PIDFinder:        rtCtrl,
		ActivityDebounce: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	rtCtrl.RegisterStopHook(portsSvc.CloseSandbox)
	t.Cleanup(func() { _ = portsSvc.Close() })

	srv, err := api.NewServer(api.ServerOptions{Config: cfg, ReadyCheck: st.Ping})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{
			Manager:          sbxMgr,
			LifecycleHandler: rtCtrl.HandleLifecycle,
		})
		strataexec.RegisterRoutes(mux, execSvc)
		strataports.RegisterRoutes(mux, portsSvc)
	})
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	})

	cli, err := client.New(client.Options{Host: cfg.Listen.Unix, Timeout: 90 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	sb, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_ports",
		Name:     "ports-vm",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = rtCtrl.Stop(context.Background(), sb.ID)
		_, _ = sbxMgr.Delete(context.Background(), sb.ID, true)
	})

	if _, err := cli.StartSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StartSandbox: %v", err)
	}
	// Create dummy secondary sandbox record so we have another real DB IP to verify SSRF rejection.
	sbOther, err := cli.CreateSandbox(ctx, client.CreateSandboxRequest{
		OwnerID:  "u_ports_other",
		Name:     "ports-other",
		Username: "bob",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = sbxMgr.Delete(context.Background(), sbOther.ID, true) })

	// 1. Start a listening TCP echo server inside sb on 0.0.0.0:18080 (background daemonized python3).
	pySrv := `import socket, threading, os, sys
if os.fork() > 0:
    sys.exit(0)
os.setsid()
if os.fork() > 0:
    sys.exit(0)
devnull = os.open(os.devnull, os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(devnull, fd)
if devnull > 2:
    os.close(devnull)
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', 18080))
s.listen(8)
def handle(c):
    with c:
        while True:
            b = c.recv(4096)
            if not b:
                break
            c.sendall(b)
while True:
    c, _ = s.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
`
	resStart, err := cli.Exec(ctx, sb.ID, client.ExecRequest{Cmd: []string{"python3", "-c", pySrv}})
	if err != nil || resStart.ExitCode != 0 {
		t.Fatalf("start echo server inside sandbox failed: res=%+v err=%v stderr=%s", resStart, err, string(resStart.Stderr))
	}

	// 2. Discover listening port via /v1/sandboxes/{id}/ports.
	var found bool
	for i := 0; i < 20; i++ {
		pr, err := cli.ListSandboxPorts(ctx, sb.ID)
		if err == nil {
			for _, p := range pr.Ports {
				if p.Port == 18080 && p.State == "LISTEN" {
					found = true
					break
				}
			}
		}
		if found {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !found {
		t.Fatalf("port 18080 not discovered via /proc/<init-pid>/net/tcp")
	}

	// 3. Record last_activity_at before tunnel, tunnel bidirectionally, verify bump.
	beforeSB, err := sbxMgr.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(25 * time.Millisecond)

	tunConn, wsConn, err := cli.DialPortTunnel(ctx, sb.ID, 18080, client.PortTunnelOptions{IdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("DialPortTunnel(18080): %v", err)
	}
	if _, err := tunConn.Write([]byte("vm-tunnel-hello\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := tunConn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "vm-tunnel-hello\n" {
		t.Fatalf("tunnel echo = %q, want vm-tunnel-hello", string(buf[:n]))
	}
	_ = tunConn.Close()
	_ = wsConn.CloseNow()

	afterSB, err := sbxMgr.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterSB.LastActivityAt == nil || (beforeSB.LastActivityAt != nil && !afterSB.LastActivityAt.After(*beforeSB.LastActivityAt)) {
		t.Fatalf("expected tunnel traffic to advance last_activity_at: before=%v after=%v", beforeSB.LastActivityAt, afterSB.LastActivityAt)
	}

	// 4. Verify nftables policy still drops sandbox-initiated TCP connections to host
	// even though host-initiated tunnel into the sandbox just succeeded!
	hostLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hostLn.Close() })
	_, hostPortStr, _ := net.SplitHostPort(hostLn.Addr().String())
	gwIP := netMgr.GatewayIP()
	pyProbe := fmt.Sprintf(`import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.5)
try:
    s.connect((%q, %s))
    print("UNEXPECTED_CONNECT")
    sys.exit(2)
except Exception as e:
    print("BLOCKED:" + type(e).__name__)
    sys.exit(0)
`, gwIP, hostPortStr)
	probeRes, err := cli.Exec(ctx, sb.ID, client.ExecRequest{Cmd: []string{"python3", "-c", pyProbe}})
	probeOut := string(probeRes.Stdout) + string(probeRes.Stderr)
	if err != nil || probeRes.ExitCode != 0 || !strings.Contains(probeOut, "BLOCKED:") {
		t.Fatalf("sandbox->host connection MUST be blocked by nft policy; res=%+v err=%v out=%s", probeRes, err, probeOut)
	}

	// 5. Negative HTTP tunnel checks against live unix-socket daemon (bad ports & host override attempts).
	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(c, "unix", cfg.Listen.Unix)
			},
		},
	}
	for _, tc := range []string{
		fmt.Sprintf("http://unix/v1/sandboxes/%s/ports/0/tunnel", sb.ID),
		fmt.Sprintf("http://unix/v1/sandboxes/%s/ports/65536/tunnel", sb.ID),
		fmt.Sprintf("http://unix/v1/sandboxes/%s/ports/18080/tunnel?host=%s", sb.ID, sbOther.IPAddr),
		fmt.Sprintf("http://unix/v1/sandboxes/%s/ports/18080/tunnel?host=127.0.0.1", sb.ID),
	} {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, tc, nil)
		if rErr != nil {
			t.Fatalf("NewRequest %s: %v", tc, rErr)
		}
		resp, err := unixClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", tc, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s status=%d, want 400", tc, resp.StatusCode)
		}
	}

	// 6. Active tunnel must terminate promptly when sandbox stops.
	tun2, ws2, err := cli.DialPortTunnel(ctx, sb.ID, 18080, client.PortTunnelOptions{IdleTimeout: 30 * time.Second})
	if err != nil {
		t.Fatalf("DialPortTunnel #2: %v", err)
	}
	defer func() { _ = tun2.Close(); _ = ws2.CloseNow() }()

	if _, err := cli.StopSandbox(ctx, sb.ID); err != nil {
		t.Fatalf("StopSandbox: %v", err)
	}
	readDone := make(chan struct{})
	go func() {
		_, _ = io.ReadAll(tun2)
		close(readDone)
	}()
	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatalf("active tunnel did not close promptly after StopSandbox")
	}
}
