//go:build integration && linux

package net_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	stratanet "github.com/jklqw/strata/internal/net"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/internal/userns"
)

const cachedUbuntuDataDir = "/var/lib/strata/cache/itest-ubuntu2404"

// startMockDNSUpstream launches an in-memory authoritative responder on 127.0.0.1:<ephemeral>
// answering A queries for "strata.test." with 93.184.216.34 and NXDOMAIN otherwise.
func startMockDNSUpstream(t *testing.T) string {
	t.Helper()
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock DNS UDP: %v", err)
	}
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	tcpLn, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		_ = udpConn.Close()
		t.Fatalf("listen mock DNS TCP: %v", err)
	}
	t.Cleanup(func() {
		_ = udpConn.Close()
		_ = tcpLn.Close()
	})

	buildResp := func(q []byte) []byte {
		if len(q) < 12 {
			return nil
		}
		// Copy query header + question section, set QR=1, AA=1, RA=1, and one A answer pointing to 93.184.216.34.
		resp := make([]byte, 0, len(q)+16)
		resp = append(resp, q...)
		resp[2] = 0x85 // QR=1, AA=1, RD copied-ish
		resp[3] = 0x80 // RA=1, NOERROR
		// Keep QDCOUNT=1, set ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
		binary.BigEndian.PutUint16(resp[4:6], 1)
		binary.BigEndian.PutUint16(resp[6:8], 1)
		binary.BigEndian.PutUint16(resp[8:10], 0)
		binary.BigEndian.PutUint16(resp[10:12], 0)
		// Answer RR: pointer to offset 12 (0xC00C), TYPE A (1), CLASS IN (1), TTL 60, RDLEN 4, IP 93.184.216.34
		resp = append(resp, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34)
		return resp
	}

	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rErr := udpConn.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			if resp := buildResp(buf[:n]); len(resp) > 0 {
				_, _ = udpConn.WriteToUDP(resp, addr)
			}
		}
	}()
	go func() {
		for {
			c, aErr := tcpLn.AcceptTCP()
			if aErr != nil {
				return
			}
			go func(conn *net.TCPConn) {
				defer func() { _ = conn.Close() }()
				var lb [2]byte
				if _, rErr := conn.Read(lb[:]); rErr != nil {
					return
				}
				ml := int(binary.BigEndian.Uint16(lb[:]))
				q := make([]byte, ml)
				if _, rErr := conn.Read(q); rErr != nil {
					return
				}
				if resp := buildResp(q); len(resp) > 0 {
					var ob [2]byte
					binary.BigEndian.PutUint16(ob[:], uint16(len(resp)))
					_, _ = conn.Write(append(ob[:], resp...))
				}
			}(c)
		}
	}()

	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

func TestTwoSandboxesNetworkDNSIPv6AndCleanupVM(t *testing.T) {
	testharness.Require(t)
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
	workRoot, err := os.MkdirTemp(filepath.Join(dataDir, "tmp"), "itest-net-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(workRoot, 0o711)
	t.Cleanup(func() { _ = os.RemoveAll(workRoot) })

	mockUpstream := startMockDNSUpstream(t)

	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Runtime.Root = filepath.Join(workRoot, "runtime", "crun")
	cfg.Net.Bridge = "strata0"
	cfg.Net.CIDR = "10.88.0.0/16"
	cfg.Net.DNSUpstreams = []string{mockUpstream}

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
		Pool:         cfg.Userns.Pool,
		SandboxesDir: cfg.SandboxesDir(),
	})
	if err != nil {
		t.Fatal(err)
	}

	netMgr, err := stratanet.NewManager(stratanet.Options{
		Config:       cfg,
		DB:           st,
		SandboxesDir: cfg.SandboxesDir(),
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

	// 1. Verify dummy L3 interface strata0 & DNS listener bound strictly on 10.88.0.1:53.
	if out, err := exec.CommandContext(ctx, "ip", "-o", "-d", "link", "show", "dev", "strata0").CombinedOutput(); err != nil || !strings.Contains(string(out), "dummy") {
		t.Fatalf("expected dummy interface strata0, got out=%q err=%v", string(out), err)
	}
	if out, err := exec.CommandContext(ctx, "ss", "-H", "-tuln", "sport", "=", ":53").CombinedOutput(); err == nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		foundGatewayOnly := false
		for _, line := range lines {
			if strings.Contains(line, "10.88.0.1:53") {
				foundGatewayOnly = true
			}
			if strings.Contains(line, "0.0.0.0:53") || strings.Contains(line, "*:53") {
				t.Fatalf("DNS forwarder leaked wildcard bind on :53: %s", line)
			}
		}
		if !foundGatewayOnly {
			t.Fatalf("expected DNS forwarder bound on 10.88.0.1:53, got ss=%q", string(out))
		}
	}

	// 2. Create & start two sandboxes concurrently.
	sbA, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_net_vm",
		Name:     "net-a",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	sbB, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_net_vm",
		Name:     "net-b",
		Username: "bob",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sbA.IPAddr == "" || sbB.IPAddr == "" || sbA.IPAddr == sbB.IPAddr {
		t.Fatalf("invalid IPAM allocations: A=%q B=%q", sbA.IPAddr, sbB.IPAddr)
	}

	for _, id := range []string{sbA.ID, sbB.ID} {
		if _, err := ctrl.Start(ctx, id); err != nil {
			t.Fatalf("Start(%s): %v", id, err)
		}
	}

	execInside := func(sbID string, uid uint32, args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		userSpec := strconv.FormatUint(uint64(uid), 10) + ":" + strconv.FormatUint(uint64(uid), 10)
		res, err := ctrl.Exec(ectx, sbID, runtime.ExecOptions{
			Args:   args,
			User:   userSpec,
			Stdout: &stdout,
			Stderr: &stderr,
		})
		if err != nil || res.ExitCode != 0 {
			t.Fatalf("exec %s %v failed: res=%+v err=%v stdout=%q stderr=%q", sbID, args, res, err, stdout.String(), stderr.String())
		}
		return stdout.String()
	}

	// 3. Inside both sandboxes as unprivileged user (uid=10000): verify resolv.conf, DNS resolution, ping gateway, and IPv6 disabled.
	for _, sb := range []*sandbox.Sandbox{sbA, sbB} {
		resolv := execInside(sb.ID, sb.UID, "/bin/cat", "/etc/resolv.conf")
		if !strings.Contains(resolv, "nameserver 10.88.0.1") {
			t.Fatalf("sandbox %s /etc/resolv.conf = %q, want nameserver 10.88.0.1", sb.ID, resolv)
		}

		// Ping gateway as non-root without CAP_NET_RAW (verifies net.ipv4.ping_group_range inside netns).
		pingOut := execInside(sb.ID, sb.UID, "/bin/ping", "-c", "1", "-W", "2", "10.88.0.1")
		if !strings.Contains(pingOut, "1 received") && !strings.Contains(pingOut, "1 packets received") {
			t.Fatalf("ping 10.88.0.1 from sandbox %s failed: %s", sb.ID, pingOut)
		}

		// Resolve strata.test via host-local forwarding resolver at 10.88.0.1:53 using python3 socket.
		resolved := strings.TrimSpace(execInside(sb.ID, sb.UID, "/usr/bin/python3", "-c", "import socket; print(socket.gethostbyname('strata.test'))"))
		if resolved != "93.184.216.34" {
			t.Fatalf("DNS lookup strata.test inside sandbox %s = %q, want 93.184.216.34", sb.ID, resolved)
		}

		// Verify IPv6 is disabled inside sandbox netns.
		disableV6 := strings.TrimSpace(execInside(sb.ID, sb.UID, "/bin/cat", "/proc/sys/net/ipv6/conf/eth0/disable_ipv6"))
		if disableV6 != "1" {
			t.Fatalf("sandbox %s disable_ipv6 = %q, want 1", sb.ID, disableV6)
		}
		ip6Out := strings.TrimSpace(execInside(sb.ID, sb.UID, "/sbin/ip", "-6", "addr", "show", "dev", "eth0"))
		if ip6Out != "" {
			t.Fatalf("expected no IPv6 addresses on eth0 inside sandbox %s, got %q", sb.ID, ip6Out)
		}
	}

	// 4. Verify host-side L3 P2P hardening & ADR-0011 ARP isolation between sandbox A and B:
	// Broadcast/ARP resolution for peer IP must not learn peer's MAC because there is no L2 domain.
	vethA := stratanet.HostVethName(sbA.ID)
	rpRaw, err := os.ReadFile(filepath.Join("/proc/sys/net/ipv4/conf", vethA, "rp_filter"))
	if err != nil || strings.TrimSpace(string(rpRaw)) != "1" {
		t.Fatalf("host veth %s rp_filter = %q (err=%v), want 1", vethA, strings.TrimSpace(string(rpRaw)), err)
	}
	arpAccRaw, err := os.ReadFile(filepath.Join("/proc/sys/net/ipv4/conf", vethA, "arp_accept"))
	if err != nil || strings.TrimSpace(string(arpAccRaw)) != "0" {
		t.Fatalf("host veth %s arp_accept = %q (err=%v), want 0", vethA, strings.TrimSpace(string(arpAccRaw)), err)
	}

	// Sandbox A attempts to ARP/probe Sandbox B IP; eth0 neighbor cache must NEVER resolve sbB's peer MAC.
	probeCtx, probeCancel := context.WithTimeout(ctx, 3*time.Second)
	_, _ = ctrl.Exec(probeCtx, sbA.ID, runtime.ExecOptions{
		Args: []string{"/bin/ping", "-c", "1", "-W", "1", sbB.IPAddr},
	})
	probeCancel()
	neighA := execInside(sbA.ID, sbA.UID, "/sbin/ip", "neigh", "show")
	if strings.Contains(neighA, sbB.IPAddr) && strings.Contains(strings.ToUpper(neighA), strings.ToUpper(stratanet.DeriveMAC("peer", sbB.ID))) {
		t.Fatalf("L2 isolation violation: sandbox A learned sandbox B peer MAC via ARP: %s", neighA)
	}

	// 5. Stop + Restart sandbox A keeps exact same IP address.
	savedIP := sbA.IPAddr
	if _, err := ctrl.Restart(ctx, sbA.ID); err != nil {
		t.Fatalf("Restart(%s): %v", sbA.ID, err)
	}
	reloadedA, err := sbxMgr.Get(ctx, sbA.ID)
	if err != nil || reloadedA.IPAddr != savedIP {
		t.Fatalf("sandbox A IP changed across Restart: got %q want %q", reloadedA.IPAddr, savedIP)
	}

	// 6. Stop both, create synthetic orphaned netns/veth, run Reconcile, then Purge both.
	for _, id := range []string{sbA.ID, sbB.ID} {
		if _, err := ctrl.Stop(ctx, id); err != nil {
			t.Fatalf("Stop(%s): %v", id, err)
		}
	}

	// Inject orphan netns + veth mimicking a mid-crash leak, verify Controller.Reconcile sweeps them.
	if out, err := exec.CommandContext(ctx, "ip", "netns", "add", "strata-orphan-leak").CombinedOutput(); err != nil {
		t.Fatalf("inject orphan netns: %v (%s)", err, string(out))
	}
	if out, err := exec.CommandContext(ctx, "ip", "link", "add", "st-deadbeef0001", "type", "dummy").CombinedOutput(); err != nil {
		t.Fatalf("inject orphan link: %v (%s)", err, string(out))
	}
	if err := ctrl.Reconcile(ctx); err != nil {
		t.Fatalf("Controller.Reconcile: %v", err)
	}
	if _, statErr := os.Stat("/run/netns/strata-orphan-leak"); !os.IsNotExist(statErr) {
		t.Fatalf("Controller.Reconcile left orphan netns /run/netns/strata-orphan-leak")
	}
	if out, _ := exec.CommandContext(ctx, "ip", "-o", "link", "show").CombinedOutput(); strings.Contains(string(out), "st-deadbeef0001") {
		t.Fatalf("Controller.Reconcile left orphan link st-deadbeef0001")
	}

	for _, id := range []string{sbA.ID, sbB.ID} {
		if _, err := sbxMgr.Delete(ctx, id, true); err != nil {
			t.Fatalf("Purge(%s): %v", id, err)
		}
	}
	allocs, err := netMgr.IPAM().ListAllocations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(allocs, func(a stratanet.IPAllocation) bool { return a.SandboxID == sbA.ID || a.SandboxID == sbB.ID }) {
		t.Fatalf("IPAM still held allocations after Purge: %+v", allocs)
	}
}
