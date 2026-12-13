//go:build integration && linux

package nft_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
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
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

type compLimitsApplier struct {
	cg  sandbox.LiveLimitsApplier
	net sandbox.LiveLimitsApplier
}

func (c compLimitsApplier) ApplyLimits(ctx context.Context, id string, l sandbox.Limits) error {
	var errs []error
	if c.cg != nil {
		if err := c.cg.ApplyLimits(ctx, id, l); err != nil {
			errs = append(errs, err)
		}
	}
	if c.net != nil {
		if err := c.net.ApplyLimits(ctx, id, l); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// setupExternalPeerNetns creates an isolated off-host external endpoint in RFC 5737 TEST-NET-2 (198.51.100.0/30)
// running an HTTP server (/whoami, /blob/<size>, /hold) and blocked TCP listeners on ports 25 and 465.
func setupExternalPeerNetns(t *testing.T) {
	t.Helper()

	const nsName = "exttest_peer"
	const hostVeth = "exttest-h"
	const peerVeth = "exttest-p"

	cleanup := func() {
		_, _ = exec.CommandContext(context.Background(), "ip", "link", "del", hostVeth).CombinedOutput()
		_, _ = exec.CommandContext(context.Background(), "ip", "netns", "del", nsName).CombinedOutput()
	}
	cleanup()

	for _, args := range [][]string{
		{"netns", "add", nsName},
		{"link", "add", hostVeth, "type", "veth", "peer", "name", peerVeth},
		{"link", "set", peerVeth, "netns", nsName},
		{"addr", "add", "198.51.100.1/30", "dev", hostVeth},
		{"link", "set", hostVeth, "up"},
		{"-n", nsName, "link", "set", "lo", "up"},
		{"-n", nsName, "addr", "add", "198.51.100.2/30", "dev", peerVeth},
		{"-n", nsName, "link", "set", peerVeth, "up"},
		{"-n", nsName, "route", "replace", "default", "via", "198.51.100.1", "dev", peerVeth},
	} {
		if out, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
			cleanup()
			t.Fatalf("ip %v failed: %v (%s)", args, err, strings.TrimSpace(string(out)))
		}
	}

	pyScript := `
import http.server, socket, threading, time

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass
    def do_GET(self):
        if self.path == "/whoami":
            body = self.client_address[0].encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/blob/"):
            n = int(self.path.split("/")[-1])
            chunk = b"x" * 65536
            self.send_response(200)
            self.send_header("Content-Length", str(n))
            self.end_headers()
            rem = n
            while rem > 0:
                take = min(rem, len(chunk))
                self.wfile.write(chunk[:take])
                self.wfile.flush()
                rem -= take
        elif self.path.startswith("/hold"):
            time.sleep(6)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

class ThreadedHTTP(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def tcp_sink(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("198.51.100.2", port))
    s.listen(16)
    while True:
        c, _ = s.accept()
        c.sendall(b"220 test\r\n")
        c.close()

for p in (25, 465):
    threading.Thread(target=tcp_sink, args=(p,), daemon=True).start()

srv = ThreadedHTTP(("198.51.100.2", 8080), Handler)
srv.serve_forever()
`
	srvCmd := exec.CommandContext(t.Context(), "ip", "netns", "exec", nsName, "/usr/bin/python3", "-c", pyScript) // #nosec G204 -- fixed test HTTP/SMTP server in netns
	if err := srvCmd.Start(); err != nil {
		cleanup()
		t.Fatalf("start external peer test server: %v", err)
	}

	t.Cleanup(func() {
		if srvCmd.Process != nil {
			_ = srvCmd.Process.Kill()
			_, _ = srvCmd.Process.Wait()
		}
		cleanup()
	})

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := (&net.Dialer{Timeout: 200 * time.Millisecond}).DialContext(t.Context(), "tcp4", "198.51.100.2:8080")
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("external peer HTTP server did not become ready in time")
}

func execInSandbox(t *testing.T, ctrl *runtime.Controller, id string, argv ...string) (int, string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := ctrl.Exec(ctx, id, runtime.ExecOptions{
		Args:   argv,
		Stdout: &stdout,
		Stderr: &stderr,
	})
	return res.ExitCode, stdout.String() + stderr.String(), err
}

func TestNFTEgressIsolationSpoofPortsAndTCVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-nft-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	setupExternalPeerNetns(t)

	// Install a foreign firewall table that MUST remain completely untouched.
	foreignScript := "add table inet foreign_guard_test\n" +
		"add chain inet foreign_guard_test forward { type filter hook forward priority -5; policy accept; }\n" +
		"add rule inet foreign_guard_test forward tcp dport 9999 counter\n"
	fCmd := exec.CommandContext(ctx, "nft", "-f", "-") // #nosec G204 -- fixed test nft table
	fCmd.Stdin = strings.NewReader(foreignScript)
	if out, err := fCmd.CombinedOutput(); err != nil {
		t.Fatalf("create foreign nft table: %v (%s)", err, out)
	}
	t.Cleanup(func() {
		_, _ = exec.CommandContext(context.Background(), "nft", "delete", "table", "inet", "foreign_guard_test").CombinedOutput()
	})

	// Host TCP listener bound on all interfaces to verify sandbox->host traffic (other than :53 DNS) is dropped.
	hostLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("listen host tcp: %v", err)
	}
	t.Cleanup(func() { _ = hostLn.Close() })
	go func() {
		for {
			c, aErr := hostLn.AcceptTCP()
			if aErr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	hostPort := hostLn.Addr().(*net.TCPAddr).Port

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime", "crun")
	cfg.Net.Bridge = "strata0"
	cfg.Net.CIDR = "10.88.0.0/16"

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

	pool, err := userns.NewPool(userns.PoolOptions{DB: st, Pool: cfg.Userns.Pool, SandboxesDir: cfg.SandboxesDir()})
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
	t.Cleanup(func() {
		if err := netMgr.Close(); err != nil {
			t.Errorf("netMgr.Close: %v", err)
		}
	})

	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:        cfg,
		DB:            st,
		Registry:      reg,
		Bus:           bus,
		Userns:        pool,
		IPAM:          netMgr.IPAM(),
		LimitsApplier: compLimitsApplier{cg: cgMgr, net: netMgr},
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

	sbA, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_nft",
		Name:     "nft-a",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Limits: &sandbox.Limits{
			MemoryMB:      256,
			CPUMillis:     500,
			PIDs:          128,
			DiskMB:        512,
			NetEgressKBps: 800,
		},
	})
	if err != nil {
		t.Fatalf("create sbA: %v", err)
	}
	t.Cleanup(func() { _, _ = sbxMgr.Delete(context.Background(), sbA.ID, true) })

	sbB, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_nft",
		Name:     "nft-b",
		Username: "bob",
		Image:    "ubuntu-24.04@1.0.1",
		Limits:   &sandbox.Limits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 512, NetEgressKBps: 10000},
	})
	if err != nil {
		t.Fatalf("create sbB: %v", err)
	}
	t.Cleanup(func() { _, _ = sbxMgr.Delete(context.Background(), sbB.ID, true) })

	if _, err := ctrl.Start(ctx, sbA.ID); err != nil {
		t.Fatalf("start sbA: %v", err)
	}
	t.Cleanup(func() { _, _ = ctrl.Stop(context.Background(), sbA.ID) })

	if _, err := ctrl.Start(ctx, sbB.ID); err != nil {
		t.Fatalf("start sbB: %v", err)
	}
	t.Cleanup(func() { _, _ = ctrl.Stop(context.Background(), sbB.ID) })

	// 1. Outbound HTTP egress succeeds AND source IP is masqueraded to 198.51.100.1.
	code, out, err := execInSandbox(t, ctrl, sbA.ID, "/usr/bin/python3", "-c",
		`import urllib.request; print(urllib.request.urlopen("http://198.51.100.2:8080/whoami", timeout=5).read().decode())`)
	if err != nil || code != 0 || strings.TrimSpace(out) != "198.51.100.1" {
		nftDump, _ := exec.CommandContext(ctx, "nft", "list", "table", "inet", "strata").CombinedOutput()
		rtDump, _ := exec.CommandContext(ctx, "ip", "route", "show").CombinedOutput()
		tcDump, _ := exec.CommandContext(ctx, "tc", "-s", "filter", "show", "dev", stratanet.HostVethName(sbA.ID), "ingress").CombinedOutput()
		t.Fatalf("expected masqueraded egress 198.51.100.1, got code=%d err=%v out=%q\n--- nft ---\n%s\n--- routes ---\n%s\n--- tc ---\n%s",
			code, err, out, nftDump, rtDump, tcDump)
	}

	// 2. Sandbox->Sandbox isolation: sbA cannot reach sbB via TCP.
	code, _, _ = execInSandbox(t, ctrl, sbA.ID, "/usr/bin/python3", "-c",
		fmt.Sprintf(`import socket,sys; s=socket.socket(); s.settimeout(1.2); sys.exit(0 if s.connect_ex((%q, 80))==0 else 42)`, sbB.IPAddr))
	if code == 0 {
		t.Fatalf("sandbox->sandbox TCP unexpectedly succeeded (%s -> %s)", sbA.IPAddr, sbB.IPAddr)
	}

	// 3. Sandbox->Host isolation: sbA cannot reach host listener on 10.88.0.1:<hostPort> or 198.51.100.1:<hostPort>.
	for _, target := range []string{"10.88.0.1", "198.51.100.1"} {
		code, _, _ = execInSandbox(t, ctrl, sbA.ID, "/usr/bin/python3", "-c",
			fmt.Sprintf(`import socket,sys; s=socket.socket(); s.settimeout(1.2); sys.exit(0 if s.connect_ex((%q, %d))==0 else 42)`, target, hostPort))
		if code == 0 {
			t.Fatalf("sandbox->host %s:%d unexpectedly succeeded (expected input drop)", target, hostPort)
		}
	}

	// 4. Blocked private / link-local metadata ranges dropped.
	for _, privIP := range []string{"169.254.169.254", "192.168.250.1", "10.99.0.1"} {
		code, _, _ = execInSandbox(t, ctrl, sbA.ID, "/usr/bin/python3", "-c",
			fmt.Sprintf(`import socket,sys; s=socket.socket(); s.settimeout(0.8); sys.exit(0 if s.connect_ex((%q, 80))==0 else 42)`, privIP))
		if code == 0 {
			t.Fatalf("sandbox->private/metadata %s unexpectedly connected", privIP)
		}
	}

	// 5. Blocked egress ports (SMTP 25, 465) dropped even toward public test peer.
	for _, port := range []int{25, 465} {
		code, _, _ = execInSandbox(t, ctrl, sbA.ID, "/usr/bin/python3", "-c",
			fmt.Sprintf(`import socket,sys; s=socket.socket(); s.settimeout(1.2); sys.exit(0 if s.connect_ex(("198.51.100.2", %d))==0 else 42)`, port))
		if code == 0 {
			t.Fatalf("blocked port %d unexpectedly reachable from sandbox", port)
		}
	}

	// 6. Anti-spoofing in prerouting: send packet with spoofed IP from inside sbA netns.
	extractSpoofPackets := func() int {
		nftOut, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", "strata").CombinedOutput()
		if err != nil {
			t.Fatalf("nft list table inet strata: %v", err)
		}
		target := "ip saddr != " + sbA.IPAddr + " counter packets "
		for _, line := range strings.Split(string(nftOut), "\n") {
			if strings.Contains(line, target) {
				rest := strings.SplitN(line, target, 2)[1]
				fields := strings.Fields(rest)
				if len(fields) > 0 {
					var n int
					_, _ = fmt.Sscanf(fields[0], "%d", &n)
					return n
				}
			}
		}
		t.Fatalf("missing anti-spoof rule for %s in:\n%s", sbA.IPAddr, nftOut)
		return 0
	}
	beforeSpoof := extractSpoofPackets()
	nsA := stratanet.NetnsName(sbA.ID)
	if out, err := exec.CommandContext(ctx, "ip", "-n", nsA, "addr", "add", "10.88.0.250/32", "dev", "eth0").CombinedOutput(); err != nil {
		t.Fatalf("add spoof alias in netns: %v (%s)", err, out)
	}
	spoofCmd := exec.CommandContext(ctx, "ip", "netns", "exec", nsA, "/usr/bin/python3", "-c",
		`import socket,sys; s=socket.socket(); s.bind(("10.88.0.250",0)); s.settimeout(1.2); sys.exit(0 if s.connect_ex(("198.51.100.2",8080))==0 else 42)`)
	if err := spoofCmd.Run(); err == nil {
		t.Fatal("spoofed source IP 10.88.0.250 unexpectedly succeeded instead of being dropped in prerouting")
	}
	_, _ = exec.CommandContext(ctx, "ip", "-n", nsA, "addr", "del", "10.88.0.250/32", "dev", "eth0").CombinedOutput()

	afterSpoof := extractSpoofPackets()
	if afterSpoof <= beforeSpoof {
		t.Fatalf("expected anti-spoof drop counter to increase after spoofed packet: before=%d after=%d", beforeSpoof, afterSpoof)
	}

	// 7. tc bandwidth limit (800 kbit/s = 100 KB/s) slows 400 KB transfer to >= 2s;
	// live update via sbxMgr.Update -> 40000 kbit/s (5 MB/s) accelerates it.
	t0 := time.Now()
	code, out, err = execInSandbox(t, ctrl, sbA.ID, "/usr/bin/python3", "-c",
		`import urllib.request; d=urllib.request.urlopen("http://198.51.100.2:8080/blob/409600", timeout=15).read(); print(len(d))`)
	cappedDur := time.Since(t0)
	if err != nil || code != 0 || strings.TrimSpace(out) != "409600" {
		t.Fatalf("capped blob transfer failed: code=%d err=%v out=%q", code, err, out)
	}
	if cappedDur < 2*time.Second {
		t.Fatalf("expected 800 kbps tc cap on 400 KB transfer to take >=2s, took %s", cappedDur)
	}

	_, err = sbxMgr.Update(ctx, sbA.ID, sandbox.UpdateRequest{
		Limits: &sandbox.Limits{
			MemoryMB:      256,
			CPUMillis:     500,
			PIDs:          128,
			DiskMB:        512,
			NetEgressKBps: 40000,
		},
	})
	if err != nil {
		t.Fatalf("sbxMgr.Update live tc rate: %v", err)
	}

	t1 := time.Now()
	code, out, err = execInSandbox(t, ctrl, sbA.ID, "/usr/bin/python3", "-c",
		`import urllib.request; d=urllib.request.urlopen("http://198.51.100.2:8080/blob/409600", timeout=15).read(); print(len(d))`)
	fastDur := time.Since(t1)
	if err != nil || code != 0 || strings.TrimSpace(out) != "409600" {
		t.Fatalf("updated blob transfer failed: code=%d err=%v out=%q", code, err, out)
	}
	if fastDur >= cappedDur {
		t.Fatalf("expected live tc increase to speed up transfer: fast=%s capped=%s", fastDur, cappedDur)
	}

	// 8. Foreign table remains completely untouched.
	if fOut, err := exec.CommandContext(ctx, "nft", "list", "table", "inet", "foreign_guard_test").CombinedOutput(); err != nil || !strings.Contains(string(fOut), "dport 9999") {
		t.Fatalf("foreign table missing or mutated: err=%v out=%s", err, fOut)
	}
}

func TestNFTConntrackCapVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	ctx := context.Background()
	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-ct-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	setupExternalPeerNetns(t)

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime", "crun")

	st, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	bus := events.NewBus(st, 64)
	ls, _ := layers.NewStore(layers.Options{LayersDir: filepath.Join(cachedUbuntuDataDir, "layers"), TmpDir: filepath.Join(workRoot, "tmp"), DB: st})
	reg, _ := images.NewRegistry(images.Options{ImagesDir: filepath.Join(cachedUbuntuDataDir, "images"), LayerStore: ls, DB: st, Verifier: layers.NewMountVerifier(ls, nil)})
	ovMgr, _ := overlay.NewManager(overlay.Options{DB: st, Registry: reg})
	cgMgr, _ := cgroup.NewManager(cgroup.Options{DataDir: workRoot, Bus: bus})
	t.Cleanup(func() { _ = cgMgr.Close() })
	pool, _ := userns.NewPool(userns.PoolOptions{DB: st, Pool: cfg.Userns.Pool, SandboxesDir: cfg.SandboxesDir()})

	nftMgr, err := nft.NewManager(nft.Options{
		Config:       cfg,
		MaxConntrack: 3,
		ConnRatePerS: 100,
	})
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

	sbxMgr, _ := sandbox.NewManager(sandbox.Options{Config: cfg, DB: st, Registry: reg, Bus: bus, Userns: pool, IPAM: netMgr.IPAM()})
	drv, _ := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{Driver: runtime.DriverCrun, RootDir: cfg.Runtime.Root})
	ctrl, _ := runtime.NewController(runtime.ControllerOptions{
		DB: st, Sandboxes: sbxMgr, Overlays: ovMgr, Cgroups: cgMgr, Net: netMgr, Driver: drv, Bus: bus, SandboxesDir: cfg.SandboxesDir(),
	})
	t.Cleanup(func() { _ = ctrl.Close() })

	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_ct",
		Name:     "ct-box",
		Username: "carol",
		Image:    "ubuntu-24.04@1.0.1",
		Limits:   &sandbox.Limits{MemoryMB: 256, CPUMillis: 500, PIDs: 128, DiskMB: 512, NetEgressKBps: 10000},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = sbxMgr.Delete(context.Background(), sb.ID, true) })
	if _, err := ctrl.Start(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = ctrl.Stop(context.Background(), sb.ID) })

	// Open 3 concurrent connections holding /hold open, then assert 4th and 5th fail due to ct count over 3.
	code, out, err := execInSandbox(t, ctrl, sb.ID, "/usr/bin/python3", "-c", `
import socket, sys
held = []
for i in range(3):
    s = socket.socket()
    s.settimeout(2)
    s.connect(("198.51.100.2", 8080))
    s.sendall(b"GET /hold HTTP/1.1\r\nHost: x\r\n\r\n")
    held.append(s)

blocked = 0
for i in range(2):
    s = socket.socket()
    s.settimeout(0.8)
    rc = s.connect_ex(("198.51.100.2", 8080))
    if rc != 0:
        blocked += 1
    s.close()

for s in held:
    s.close()
print("blocked=" + str(blocked))
sys.exit(0 if blocked >= 1 else 1)
`)
	if err != nil || code != 0 {
		t.Fatalf("conntrack limit test failed: code=%d err=%v out=%q", code, err, out)
	}
}

func TestKill9StratadReconcileZeroLeaksVM(t *testing.T) {
	if _, err := os.Stat(filepath.Join(cachedUbuntuDataDir, "images", "ubuntu-24.04", "1.0.1.json")); err != nil {
		t.Skipf("cached ubuntu-24.04@1.0.1 image not present at %s: %v", cachedUbuntuDataDir, err)
	}
	testharness.Require(t)

	dataDir := os.Getenv("STRATA_DATA_DIR")
	if dataDir == "" {
		dataDir = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-kill9-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	if err := os.Symlink(filepath.Join(cachedUbuntuDataDir, "layers"), filepath.Join(workRoot, "layers")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(cachedUbuntuDataDir, "images"), filepath.Join(workRoot, "images")); err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	stratadBin := filepath.Join(binDir, "stratad")
	strataInitBin := filepath.Join(binDir, "strata-init")
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", stratadBin, filepath.Join(repoRoot, "cmd/stratad")).CombinedOutput(); err != nil {
		t.Fatalf("build stratad: %v (%s)", err, out)
	}
	bInit := exec.CommandContext(t.Context(), "go", "build", "-o", strataInitBin, filepath.Join(repoRoot, "cmd/strata-init"))
	bInit.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := bInit.CombinedOutput(); err != nil {
		t.Fatalf("build strata-init: %v (%s)", err, out)
	}

	sockPath := filepath.Join(workRoot, "stratad.sock")
	cfgPath := filepath.Join(workRoot, "strata.yaml")
	cfgYAML := fmt.Sprintf(`data_dir: %q
listen:
  unix: %q
  tcp: ""
runtime:
  driver: crun
  root: %q
net:
  bridge: strata0
  cidr: 10.88.0.0/16
`, workRoot, sockPath, filepath.Join(workRoot, "runtime", "crun"))
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	spawnStratad := func() (*exec.Cmd, *bytes.Buffer) {
		cmd := exec.CommandContext(t.Context(), stratadBin, "--config", cfgPath) // #nosec G204 -- test built stratad
		cmd.Env = append(os.Environ(), "STRATA_INIT_BIN="+strataInitBin)
		var logs bytes.Buffer
		cmd.Stdout = &logs
		cmd.Stderr = &logs
		if err := cmd.Start(); err != nil {
			t.Fatalf("start stratad: %v", err)
		}
		httpc := &http.Client{
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
				},
			},
			Timeout: 2 * time.Second,
		}
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			readyReq, rErr := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://unix/readyz", nil)
			if rErr == nil {
				var resp *http.Response
				resp, rErr = httpc.Do(readyReq)
				if rErr == nil {
					_ = resp.Body.Close()
					if resp.StatusCode == http.StatusOK {
						return cmd, &logs
					}
				}
			}
			time.Sleep(100 * time.Millisecond)
		}
		_ = cmd.Process.Kill()
		t.Fatalf("stratad did not become ready:\n%s", logs.String())
		return nil, nil
	}

	unixClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sockPath)
			},
		},
		Timeout: 20 * time.Second,
	}

	dCmd, dLogs := spawnStratad()
	cleanedFirst := false
	t.Cleanup(func() {
		if !cleanedFirst && dCmd.Process != nil {
			_ = dCmd.Process.Kill()
			_, _ = dCmd.Process.Wait()
		}
	})

	reqBody := `{"owner_id":"u_kill","name":"k9box","username":"dave","image":"ubuntu-24.04@1.0.1","limits":{"memory_mb":256,"cpu_millis":500,"pids":128,"disk_mb":512,"net_egress_kbps":1000}}`
	createReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://unix/v1/sandboxes", strings.NewReader(reqBody))
	if err != nil {
		t.Fatalf("NewRequest POST /v1/sandboxes: %v", err)
	}
	createReq.Header.Set("Content-Type", "application/json")
	resp, err := unixClient.Do(createReq)
	if err != nil {
		t.Fatalf("POST /v1/sandboxes: %v", err)
	}
	var created struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode create response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || created.ID == "" {
		t.Fatalf("unexpected create status=%d id=%q logs=%s", resp.StatusCode, created.ID, dLogs.String())
	}

	startReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://unix/v1/sandboxes/"+created.ID+":start", nil)
	if err != nil {
		t.Fatalf("NewRequest POST start: %v", err)
	}
	startResp, err := unixClient.Do(startReq)
	if err != nil {
		t.Fatalf("POST start: %v", err)
	}
	_ = startResp.Body.Close()
	if startResp.StatusCode != http.StatusOK {
		t.Fatalf("start status=%d logs=%s", startResp.StatusCode, dLogs.String())
	}

	// Simulate sudden daemon crash with SIGKILL while sandbox + netns + veth + nft + tc are live.
	if err := dCmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("SIGKILL stratad: %v", err)
	}
	_, _ = dCmd.Process.Wait()
	cleanedFirst = true

	// Inject orphan netns + orphan veth to confirm Reconcile sweeps stale labelled network resources.
	_, _ = exec.CommandContext(t.Context(), "ip", "netns", "add", "strata-orphan99").CombinedOutput()
	_, _ = exec.CommandContext(t.Context(), "ip", "link", "add", "st-deadbeefdead", "type", "dummy").CombinedOutput()
	t.Cleanup(func() {
		_, _ = exec.CommandContext(context.Background(), "ip", "netns", "del", "strata-orphan99").CombinedOutput()
		_, _ = exec.CommandContext(context.Background(), "ip", "link", "del", "st-deadbeefdead").CombinedOutput()
	})

	dCmd2, dLogs2 := spawnStratad()
	t.Cleanup(func() {
		if dCmd2.Process != nil {
			_ = dCmd2.Process.Signal(syscall.SIGTERM)
			done := make(chan struct{})
			go func() {
				_, _ = dCmd2.Process.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				_ = dCmd2.Process.Kill()
				<-done
			}
		}
	})

	if out, err := exec.CommandContext(t.Context(), "ip", "netns", "list").CombinedOutput(); err == nil && strings.Contains(string(out), "strata-orphan99") {
		t.Fatalf("expected startup Reconcile to remove orphan netns strata-orphan99, got:\n%s", out)
	}
	if out, err := exec.CommandContext(t.Context(), "ip", "link", "show", "dev", "st-deadbeefdead").CombinedOutput(); err == nil {
		t.Fatalf("expected startup Reconcile to remove orphan veth st-deadbeefdead, got:\n%s", out)
	}

	stopReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://unix/v1/sandboxes/"+created.ID+":stop", nil)
	stopResp, err := unixClient.Do(stopReq)
	if err != nil {
		t.Fatalf("POST stop: %v", err)
	}
	_ = stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusOK {
		t.Fatalf("stop status=%d logs=%s", stopResp.StatusCode, dLogs2.String())
	}

	delReq, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, "http://unix/v1/sandboxes/"+created.ID+"?purge=true", nil)
	delResp, err := unixClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE purge: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK && delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status=%d logs=%s", delResp.StatusCode, dLogs2.String())
	}

	if err := dCmd2.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM stratad2: %v", err)
	}
	_, _ = dCmd2.Process.Wait()
	dCmd2.Process = nil
}
