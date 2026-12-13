package net

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/store"
)

func TestParseNetworkCIDR(t *testing.T) {
	nr, err := ParseNetworkCIDR("10.88.0.0/16")
	if err != nil {
		t.Fatalf("ParseNetworkCIDR(10.88.0.0/16): %v", err)
	}
	if nr.NetworkIP.String() != "10.88.0.0" {
		t.Errorf("NetworkIP = %s, want 10.88.0.0", nr.NetworkIP)
	}
	if nr.GatewayIP.String() != "10.88.0.1" {
		t.Errorf("GatewayIP = %s, want 10.88.0.1", nr.GatewayIP)
	}
	if nr.FirstHostIP.String() != "10.88.0.2" {
		t.Errorf("FirstHostIP = %s, want 10.88.0.2", nr.FirstHostIP)
	}
	if nr.LastHostIP.String() != "10.88.255.254" {
		t.Errorf("LastHostIP = %s, want 10.88.255.254", nr.LastHostIP)
	}
	if nr.BroadcastIP.String() != "10.88.255.255" {
		t.Errorf("BroadcastIP = %s, want 10.88.255.255", nr.BroadcastIP)
	}
	if nr.UsableCount != 65533 {
		t.Errorf("UsableCount = %d, want 65533", nr.UsableCount)
	}

	nr28, err := ParseNetworkCIDR("192.168.100.0/28")
	if err != nil {
		t.Fatalf("ParseNetworkCIDR(/28): %v", err)
	}
	if nr28.UsableCount != 13 || nr28.FirstHostIP.String() != "192.168.100.2" || nr28.LastHostIP.String() != "192.168.100.14" {
		t.Errorf("unexpected /28 range: %+v", nr28)
	}

	for _, bad := range []string{"", "not-a-cidr", "fd00::/64", "10.0.0.0/29", "10.0.0.0/7"} {
		if _, err := ParseNetworkCIDR(bad); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("ParseNetworkCIDR(%q) error = %v, want ErrInvalidConfig", bad, err)
		}
	}
}

func TestIPAMAllocateReleaseNoReuseAndExhaustion(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "ipam.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	sbDirRoot := filepath.Join(tmp, "sandboxes")
	ipam, err := NewIPAM(IPAMOptions{
		DB:           st,
		CIDR:         "10.88.1.0/28", // 13 usable hosts (.2..14)
		SandboxesDir: sbDirRoot,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Concurrent allocation across 13 goroutines.
	const total = 13
	results := make([]string, total)
	errs := make([]error, total)
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := "sbx_test_" + string(rune('a'+idx))
			results[idx], errs[idx] = ipam.AllocateIP(ctx, id)
		}(i)
	}
	wg.Wait()

	seen := make(map[string]bool)
	for i := 0; i < total; i++ {
		if errs[i] != nil {
			t.Fatalf("concurrent AllocateIP #%d failed: %v", i, errs[i])
		}
		if seen[results[i]] {
			t.Fatalf("duplicate IP %s allocated concurrently", results[i])
		}
		seen[results[i]] = true
	}

	// Idempotent repeat returns existing IP.
	again, err := ipam.AllocateIP(ctx, "sbx_test_a")
	if err != nil || again != results[0] {
		t.Fatalf("idempotent AllocateIP = (%q, %v), want %q", again, err, results[0])
	}

	// 14th allocation must fail with ErrIPAMExhausted.
	if _, err := ipam.AllocateIP(ctx, "sbx_extra"); !errors.Is(err, ErrIPAMExhausted) {
		t.Fatalf("expected ErrIPAMExhausted, got %v", err)
	}

	// Simulate existing disk directory for sbx_test_b -> ReleaseIP MUST refuse.
	sbBDir := filepath.Join(sbDirRoot, "sbx_test_b")
	if err := os.MkdirAll(sbBDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ipam.ReleaseIP(ctx, "sbx_test_b"); !errors.Is(err, ErrSandboxDataExists) {
		t.Fatalf("expected ErrSandboxDataExists while dir exists, got %v", err)
	}
	_ = os.RemoveAll(sbBDir)

	// Simulate existing DB row (e.g. soft-deleted sandbox) -> ReleaseIP MUST refuse.
	now := time.Now().UnixNano()
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO owners (id, next_uid, key_version, created_at, updated_at) VALUES ('o1', 10000, 1, ?, ?)`, now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO sandboxes (id, owner_id, name, username, uid, image, limits_json, idle_policy_json, state, ip_addr, created_at, updated_at, deleted_at)
		VALUES ('sbx_test_b', 'o1', 'box-b', 'alice', 10000, 'ubuntu-24.04@1.0.1', '{}', '{}', 'deleting', ?, ?, ?, ?)`,
		results[1], now, now, now,
	); err != nil {
		t.Fatal(err)
	}
	if err := ipam.ReleaseIP(ctx, "sbx_test_b"); !errors.Is(err, ErrSandboxDataExists) {
		t.Fatalf("expected ErrSandboxDataExists while soft-deleted DB row exists, got %v", err)
	}
	if _, err := st.DB().ExecContext(ctx, `DELETE FROM sandboxes WHERE id = 'sbx_test_b'`); err != nil {
		t.Fatal(err)
	}

	// Once disk & DB state are gone, ReleaseIP succeeds and frees that IP for reuse.
	if err := ipam.ReleaseIP(ctx, "sbx_test_b"); err != nil {
		t.Fatalf("ReleaseIP after purge: %v", err)
	}
	reused, err := ipam.AllocateIP(ctx, "sbx_extra")
	if err != nil {
		t.Fatalf("AllocateIP after ReleaseIP: %v", err)
	}
	if reused != results[1] {
		t.Fatalf("reused IP = %s, want released IP %s", reused, results[1])
	}
}

func TestDNSForwarderSecurityAndForwarding(t *testing.T) {
	// Mock upstream DNS server on 127.0.0.1:<ephemeral> supporting both UDP & TCP.
	mockUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mockUDP.Close() }()
	mockPort := mockUDP.LocalAddr().(*net.UDPAddr).Port

	mockTCP, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: mockPort})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mockTCP.Close() }()

	var upstreamHits atomic.Uint64
	replyDNS := func(q []byte) []byte {
		upstreamHits.Add(1)
		resp := make([]byte, len(q))
		copy(resp, q)
		resp[2] |= 0x80 // QR=1
		resp[3] = 0x80  // RA=1, NOERROR
		return resp
	}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, rErr := mockUDP.ReadFromUDP(buf)
			if rErr != nil {
				return
			}
			_, _ = mockUDP.WriteToUDP(replyDNS(buf[:n]), addr)
		}
	}()
	go func() {
		for {
			c, aErr := mockTCP.AcceptTCP()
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
				resp := replyDNS(q)
				var out [2]byte
				binary.BigEndian.PutUint16(out[:], uint16(len(resp)))
				_, _ = conn.Write(append(out[:], resp...))
			}(c)
		}
	}()

	// Use loopback sub-block 127.0.1.0/28 so kernel Linux loopback supports distinct source IPs:
	// gateway = 127.0.1.1, allowed sandbox = 127.0.1.2, unauthorized source = 127.0.0.1.
	nr, err := ParseNetworkCIDR("127.0.1.0/28")
	if err != nil {
		t.Fatal(err)
	}
	fwd, err := StartDNSForwarder(DNSOptions{
		Range:     nr,
		ListenIP:  nr.GatewayIP,
		AllowZero: true,
		Upstreams: []string{mockUDP.LocalAddr().String()},
		RateQPS:   1,
		RateBurst: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fwd.Close() }()

	if fwd.ListenAddr().Addr() != nr.GatewayIP {
		t.Fatalf("DNS bound to %v, must bind solely to gateway %v", fwd.ListenAddr(), nr.GatewayIP)
	}

	buildQuery := func(id uint16) []byte {
		q := make([]byte, 18)
		binary.BigEndian.PutUint16(q[0:2], id)
		q[2] = 0x01 // RD=1
		binary.BigEndian.PutUint16(q[4:6], 1)
		return q
	}

	// 1. Valid UDP query from allowed sandbox IP 127.0.1.2 succeeds.
	cAllowed, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 1, 2)}, net.UDPAddrFromAddrPort(fwd.ListenAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cAllowed.Close() }()
	_ = cAllowed.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := cAllowed.Write(buildQuery(0x1234)); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 512)
	n, err := cAllowed.Read(rbuf)
	if err != nil || n < 12 || rbuf[0] != 0x12 || rbuf[1] != 0x34 || (rbuf[2]&0x80) == 0 {
		t.Fatalf("allowed UDP DNS failed: n=%d err=%v", n, err)
	}

	// 2. Valid TCP query from allowed sandbox IP 127.0.1.2 succeeds.
	tAllowed, err := net.DialTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 1, 2)}, net.TCPAddrFromAddrPort(fwd.ListenAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tAllowed.Close() }()
	_ = tAllowed.SetDeadline(time.Now().Add(2 * time.Second))
	tq := buildQuery(0x5678)
	var tlen [2]byte
	binary.BigEndian.PutUint16(tlen[:], uint16(len(tq)))
	if _, err := tAllowed.Write(append(tlen[:], tq...)); err != nil {
		t.Fatal(err)
	}
	if _, err := tAllowed.Read(tlen[:]); err != nil {
		t.Fatal(err)
	}
	tr := make([]byte, binary.BigEndian.Uint16(tlen[:]))
	if _, err := tAllowed.Read(tr); err != nil || tr[0] != 0x56 || tr[1] != 0x78 {
		t.Fatalf("allowed TCP DNS failed: err=%v", err)
	}

	// 3. Unauthorized source IP (127.0.0.1) MUST be dropped with no reply and zero upstream hits.
	hitsBefore := upstreamHits.Load()
	cUnauth, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.UDPAddrFromAddrPort(fwd.ListenAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cUnauth.Close() }()
	_ = cUnauth.SetDeadline(time.Now().Add(150 * time.Millisecond))
	if _, err := cUnauth.Write(buildQuery(0x9999)); err != nil {
		t.Fatal(err)
	}
	if _, rErr := cUnauth.Read(rbuf); rErr == nil {
		t.Fatal("expected unauthorized source DNS query to be silently dropped")
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatal("unauthorized DNS query reached upstream forwarder")
	}

	// 4. Rate limiting on burst > 2 from 127.0.1.3 drops excess queries.
	cBurst, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 1, 3)}, net.UDPAddrFromAddrPort(fwd.ListenAddr()))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cBurst.Close() }()
	for i := 0; i < 6; i++ {
		_, _ = cBurst.Write(buildQuery(uint16(0x2000 + i)))
	}
	time.Sleep(100 * time.Millisecond)

	stats := fwd.Stats()
	if stats.DroppedSource < 1 {
		t.Errorf("expected DroppedSource >= 1, got %+v", stats)
	}
	if stats.DroppedRateLimit < 1 {
		t.Errorf("expected DroppedRateLimit >= 1, got %+v", stats)
	}
}

func TestNamingMACAndValidationSecurity(t *testing.T) {
	v1 := HostVethName("sbx_0123456789abcdef01234567")
	v2 := HostVethName("sbx_0123456789abcdef01234568")
	if len(v1) != 15 || !strings.HasPrefix(v1, "st-") {
		t.Fatalf("HostVethName = %q (len=%d), want st-<12hex> len 15", v1, len(v1))
	}
	if v1 == v2 {
		t.Fatal("distinct sandbox IDs collided on host veth name")
	}
	mac := DeriveMAC("peer", "sbx_0123456789abcdef01234567")
	hw, err := net.ParseMAC(mac)
	if err != nil {
		t.Fatalf("DeriveMAC invalid: %v", err)
	}
	if (hw[0] & 0x03) != 0x02 {
		t.Fatalf("MAC %s must be unicast locally administered (LSB 0x02)", mac)
	}

	for _, badIface := range []string{"", "too-long-interface-name-16", "bad/slash", "bad space", "../escape"} {
		if err := validateInterfaceName(badIface); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("validateInterfaceName(%q) = %v, want ErrInvalidConfig", badIface, err)
		}
	}

	if runtime.GOOS == "linux" {
		if err := writeProcSys("../etc/passwd", "1"); err == nil {
			t.Fatal("openProcSys accepted traversal path")
		}
	}
}

func TestDNSForwarderHelperAddrPortString(t *testing.T) {
	ap := netip.MustParseAddrPort("127.0.0.1:5353")
	if ap.String() != "127.0.0.1:5353" {
		t.Fatalf("unexpected addrport string %s", ap)
	}
}
