package ports_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jklqw/strata/internal/ports"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/pkg/client"
)

type fakeSandboxStore struct {
	mu      sync.Mutex
	items   map[string]*sandbox.Sandbox
	touches map[string]int
	lastAt  map[string]time.Time
}

func newFakeSandboxStore(items ...*sandbox.Sandbox) *fakeSandboxStore {
	m := make(map[string]*sandbox.Sandbox, len(items))
	for _, sb := range items {
		cp := *sb
		m[sb.ID] = &cp
	}
	return &fakeSandboxStore{
		items:   m,
		touches: make(map[string]int),
		lastAt:  make(map[string]time.Time),
	}
}

func (f *fakeSandboxStore) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sb, ok := f.items[id]
	if !ok {
		return nil, sandbox.ErrNotFound
	}
	cp := *sb
	return &cp, nil
}

func (f *fakeSandboxStore) TouchActivity(_ context.Context, id string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.items[id]; !ok {
		return sandbox.ErrNotFound
	}
	f.touches[id]++
	f.lastAt[id] = at
	return nil
}

func (f *fakeSandboxStore) TouchCount(id string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.touches[id]
}

type fakePIDFinder struct {
	pid int
	err error
}

func (f *fakePIDFinder) VerifiedInitPID(context.Context, string) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return f.pid, nil
}

func makeFakeProcInit(t *testing.T, procRoot string, pid int, comm string, cmdline []string, tcp, tcp6 string) {
	t.Helper()
	pidDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
	if err := os.MkdirAll(filepath.Join(pidDir, "net"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rawCmd := strings.Join(cmdline, "\x00") + "\x00"
	if err := os.WriteFile(filepath.Join(pidDir, "cmdline"), []byte(rawCmd), 0o644); err != nil {
		t.Fatal(err)
	}
	if tcp != "" {
		if err := os.WriteFile(filepath.Join(pidDir, "net", "tcp"), []byte(tcp), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if tcp6 != "" {
		if err := os.WriteFile(filepath.Join(pidDir, "net", "tcp6"), []byte(tcp6), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParseProcNetTCP(t *testing.T) {
	// 0100007F -> 127.0.0.1, 1F90 -> 8080, state 0A = LISTEN, state 01 = ESTABLISHED
	// 00000000 -> 0.0.0.0, 0050 -> 80
	// 0200580A -> 10.88.0.2, 0BB8 -> 3000
	raw4 := strings.Join([]string{
		"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000 100 0 0 10 0",
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  10000       0 1002 1 0000 100 0 0 10 0",
		"   2: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  10000       0 1002 1 0000 100 0 0 10 0", // dup
		"   3: 0200580A:0BB8 0100580A:9C40 01 00000000:00000000 00:00000000 00000000  10000       0 1003 1 0000 100 0 0 10 0", // established, ignored
		"   4: 0200580A:0000 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1004 1 0000 100 0 0 10 0", // port 0, ignored
	}, "\n")

	got4 := ports.ParseProcNetTCP(raw4, "tcp")
	if len(got4) != 2 {
		t.Fatalf("got %d entries (%+v), want 2", len(got4), got4)
	}
	if got4[0].Address != "0.0.0.0" || got4[0].Port != 80 || got4[0].Inode != 1001 || got4[0].UID != 0 {
		t.Fatalf("entry 0 mismatch: %+v", got4[0])
	}
	if got4[1].Address != "127.0.0.1" || got4[1].Port != 8080 || got4[1].Inode != 1002 || got4[1].UID != 10000 {
		t.Fatalf("entry 1 mismatch: %+v", got4[1])
	}

	// IPv6 "::1" in /proc/net/tcp6: 4x32-bit LE words -> 00000000000000000000000001000000
	raw6 := strings.Join([]string{
		"  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
		"   0: 00000000000000000000000001000000:1388 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000 100 0 0 10 0",
	}, "\n")
	got6 := ports.ParseProcNetTCP(raw6, "tcp6")
	if len(got6) != 1 || got6[0].Address != "::1" || got6[0].Port != 5000 || got6[0].Protocol != "tcp6" {
		t.Fatalf("got6=%+v, want ::1:5000", got6)
	}
}

func TestVerifyInitProcessNegativeAndTrailingFlag(t *testing.T) {
	procRoot := t.TempDir()
	sb := &sandbox.Sandbox{ID: "sbx_aabbccddeeff", Username: "alice", UID: 10000, State: sandbox.StateRunning}

	// Valid with trailing --uid=10000 flag.
	makeFakeProcInit(t, procRoot, 4242, "strata-init", []string{"/sbin/strata-init", "--username", "alice", "--uid=10000"}, "", "")
	if err := ports.VerifyInitProcess(procRoot, 4242, sb); err != nil {
		t.Fatalf("valid init process rejected: %v", err)
	}

	// Spoofed comm.
	makeFakeProcInit(t, procRoot, 4243, "python3", []string{"/sbin/strata-init", "--username", "alice", "--uid", "10000"}, "", "")
	if err := ports.VerifyInitProcess(procRoot, 4243, sb); err == nil {
		t.Fatalf("expected error for wrong comm")
	}

	// Different sandbox's strata-init PID.
	makeFakeProcInit(t, procRoot, 4244, "strata-init", []string{"/sbin/strata-init", "--username", "bob", "--uid", "10001"}, "", "")
	if err := ports.VerifyInitProcess(procRoot, 4244, sb); err == nil {
		t.Fatalf("expected error for mismatched sandbox username/uid")
	}
}

func TestParsePortAndResolveSandboxDialTarget(t *testing.T) {
	for _, bad := range []string{"", "0", "-1", "65536", "http", "8080/tcp"} {
		if _, err := ports.ParsePort(bad); !errors.Is(err, ports.ErrInvalidPort) {
			t.Fatalf("ParsePort(%q) err=%v, want ErrInvalidPort", bad, err)
		}
	}
	for _, good := range []string{"1", "80", " 8080 ", "65535"} {
		if p, err := ports.ParsePort(good); err != nil || p == 0 {
			t.Fatalf("ParsePort(%q) got (%d, %v)", good, p, err)
		}
	}

	// ResolveSandboxDialTarget negative tests
	for _, tc := range []struct {
		name string
		sb   *sandbox.Sandbox
		port uint16
	}{
		{name: "nil", sb: nil, port: 80},
		{name: "stopped", sb: &sandbox.Sandbox{ID: "sbx_1", State: sandbox.StateStopped, IPAddr: "10.88.0.2"}, port: 80},
		{name: "empty_ip", sb: &sandbox.Sandbox{ID: "sbx_1", State: sandbox.StateRunning, IPAddr: ""}, port: 80},
		{name: "loopback", sb: &sandbox.Sandbox{ID: "sbx_1", State: sandbox.StateRunning, IPAddr: "127.0.0.1"}, port: 80},
		{name: "metadata", sb: &sandbox.Sandbox{ID: "sbx_1", State: sandbox.StateRunning, IPAddr: "169.254.169.254"}, port: 80},
		{name: "unspecified", sb: &sandbox.Sandbox{ID: "sbx_1", State: sandbox.StateRunning, IPAddr: "0.0.0.0"}, port: 80},
		{name: "ipv6", sb: &sandbox.Sandbox{ID: "sbx_1", State: sandbox.StateRunning, IPAddr: "fe80::1"}, port: 80},
		{name: "port0", sb: &sandbox.Sandbox{ID: "sbx_1", State: sandbox.StateRunning, IPAddr: "10.88.0.2"}, port: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ports.ResolveSandboxDialTarget(tc.sb, tc.port); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	got, err := ports.ResolveSandboxDialTarget(&sandbox.Sandbox{ID: "sbx_1", State: sandbox.StateRunning, IPAddr: "10.88.0.2"}, 8080)
	if err != nil || got != "10.88.0.2:8080" {
		t.Fatalf("ResolveSandboxDialTarget = (%q, %v), want 10.88.0.2:8080", got, err)
	}
}

func startEchoTCPServer(t *testing.T) net.Listener {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln
}

func newTestPortsHTTPServer(t *testing.T, opts ports.Options) (*httptest.Server, *ports.Service) {
	t.Helper()
	svc, err := ports.NewService(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	mux := http.NewServeMux()
	ports.RegisterRoutes(mux, svc)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts, svc
}

func TestPortsHandlerDiscoverAndNegativeTunnelRequests(t *testing.T) {
	procRoot := t.TempDir()
	sbRun := &sandbox.Sandbox{
		ID:       "sbx_111111111111",
		OwnerID:  "u1",
		Name:     "box1",
		Username: "alice",
		UID:      10000,
		State:    sandbox.StateRunning,
		IPAddr:   "10.88.0.5",
	}
	sbStop := &sandbox.Sandbox{
		ID:       "sbx_222222222222",
		OwnerID:  "u1",
		Name:     "box2",
		Username: "alice",
		UID:      10000,
		State:    sandbox.StateStopped,
		IPAddr:   "10.88.0.6",
	}
	store := newFakeSandboxStore(sbRun, sbStop)
	tcpRaw := "  sl  local_address rem_address st\n   0: 00000000:1F90 00000000:0000 0A 0:0 0:0 0 10000 0 555 1 0 0 0 0 0\n"
	makeFakeProcInit(t, procRoot, 7777, "strata-init", []string{"/sbin/strata-init", "--username", "alice", "--uid", "10000"}, tcpRaw, "")

	ln := startEchoTCPServer(t)
	var dialedTarget atomic.Value
	ts, _ := newTestPortsHTTPServer(t, ports.Options{
		Sandboxes: store,
		PIDFinder: &fakePIDFinder{pid: 7777},
		ProcRoot:  procRoot,
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			dialedTarget.Store(addr)
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", ln.Addr().String())
		},
	})

	cli, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Discover ports on running sandbox via pkg/client
	res, err := cli.ListSandboxPorts(t.Context(), sbRun.ID)
	if err != nil {
		t.Fatalf("ListSandboxPorts: %v", err)
	}
	if len(res.Ports) != 1 || res.Ports[0].Port != 8080 {
		t.Fatalf("unexpected ports: %+v", res.Ports)
	}

	// 2. Discover on stopped sandbox -> 409
	if _, err := cli.ListSandboxPorts(t.Context(), sbStop.ID); err == nil {
		t.Fatalf("expected error listing ports for stopped sandbox")
	}

	// 3. Negative tunnel URLs (forbidden target override params, invalid ports, stopped sandbox)
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/v1/sandboxes/" + sbRun.ID + "/ports/0/tunnel", http.StatusBadRequest},
		{"/v1/sandboxes/" + sbRun.ID + "/ports/65536/tunnel", http.StatusBadRequest},
		{"/v1/sandboxes/" + sbRun.ID + "/ports/notaport/tunnel", http.StatusBadRequest},
		{"/v1/sandboxes/" + sbRun.ID + "/ports/8080/tunnel?host=10.88.0.99", http.StatusBadRequest},
		{"/v1/sandboxes/" + sbRun.ID + "/ports/8080/tunnel?ip=127.0.0.1", http.StatusBadRequest},
		{"/v1/sandboxes/" + sbRun.ID + "/ports/8080/tunnel?target=169.254.169.254", http.StatusBadRequest},
		{"/v1/sandboxes/" + sbRun.ID + "/ports/8080/tunnel?idle_timeout=-5s", http.StatusBadRequest},
		{"/v1/sandboxes/" + sbStop.ID + "/ports/8080/tunnel", http.StatusConflict},
		{"/v1/sandboxes/sbx_999999999999/ports/8080/tunnel", http.StatusNotFound},
	} {
		req, rErr := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+tc.path, nil)
		if rErr != nil {
			t.Fatalf("NewRequest %s: %v", tc.path, rErr)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("GET %s status=%d, want %d", tc.path, resp.StatusCode, tc.want)
		}
	}

	// 4. Valid bidirectional tunnel verifies DB-only IP dialed & TouchActivity bumped
	conn, wsConn, err := cli.DialPortTunnel(t.Context(), sbRun.ID, 8080, client.PortTunnelOptions{})
	if err != nil {
		t.Fatalf("DialPortTunnel: %v", err)
	}
	defer func() {
		_ = conn.Close()
		_ = wsConn.CloseNow()
	}()

	if gotDial, _ := dialedTarget.Load().(string); gotDial != "10.88.0.5:8080" {
		t.Fatalf("tunnel dialed %q, want DB IP 10.88.0.5:8080", gotDial)
	}
	if _, err := conn.Write([]byte("ping-tunnel\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "ping-tunnel\n" {
		t.Fatalf("echo=%q, want ping-tunnel", string(buf[:n]))
	}
	if store.TouchCount(sbRun.ID) == 0 {
		t.Fatalf("expected TouchActivity to be called for tunnel")
	}
}

func TestTunnelConcurrencyCapIdleTimeoutAndCloseSandbox(t *testing.T) {
	sb := &sandbox.Sandbox{ID: "sbx_333333333333", State: sandbox.StateRunning, IPAddr: "10.88.0.7"}
	store := newFakeSandboxStore(sb)
	ln := startEchoTCPServer(t)

	ts, svc := newTestPortsHTTPServer(t, ports.Options{
		Sandboxes:            store,
		PIDFinder:            &fakePIDFinder{pid: 1},
		MaxTunnelsPerSandbox: 2,
		IdleTimeout:          250 * time.Millisecond,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", ln.Addr().String())
		},
	})
	cli, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}

	c1, ws1, err := cli.DialPortTunnel(t.Context(), sb.ID, 8080, client.PortTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close(); _ = ws1.CloseNow() }()

	c2, ws2, err := cli.DialPortTunnel(t.Context(), sb.ID, 8081, client.PortTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close(); _ = ws2.CloseNow() }()

	// 3rd tunnel exceeds cap=2 -> 429
	if c3, ws3, err := cli.DialPortTunnel(t.Context(), sb.ID, 8082, client.PortTunnelOptions{}); err == nil {
		_ = c3.Close()
		_ = ws3.CloseNow()
		t.Fatalf("expected 429 error on 3rd concurrent tunnel")
	}

	// Idle timeout tears down c1/c2 if no traffic flows.
	_, _, err = ws1.Read(t.Context())
	if err == nil {
		t.Fatalf("expected idle timeout to close tunnel")
	}

	// CloseSandbox cancels an active tunnel immediately and frees slots.
	c4, ws4, err := cli.DialPortTunnel(t.Context(), sb.ID, 8083, client.PortTunnelOptions{IdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("dial after idle release failed: %v", err)
	}
	defer func() { _ = c4.Close(); _ = ws4.CloseNow() }()

	svc.CloseSandbox(sb.ID)
	readCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if _, _, err := ws4.Read(readCtx); err == nil {
		t.Fatalf("expected CloseSandbox to terminate active tunnel")
	}
}

func TestTunnelRateLimit(t *testing.T) {
	sb := &sandbox.Sandbox{ID: "sbx_444444444444", State: sandbox.StateRunning, IPAddr: "10.88.0.8"}
	store := newFakeSandboxStore(sb)
	ln := startEchoTCPServer(t)

	ts, _ := newTestPortsHTTPServer(t, ports.Options{
		Sandboxes:      store,
		PIDFinder:      &fakePIDFinder{pid: 1},
		MaxBytesPerSec: 32 * 1024, // 32 KiB/s (burst 32 KiB)
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp4", ln.Addr().String())
		},
	})
	cli, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}

	conn, wsConn, err := cli.DialPortTunnel(t.Context(), sb.ID, 9000, client.PortTunnelOptions{IdleTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(); _ = wsConn.CloseNow() }()

	// Write 48 KiB (initial 32 KiB burst + 16 KiB -> should take at least ~350ms on 32 KiB/s rate).
	payload := bytes.Repeat([]byte("A"), 48*1024)
	start := time.Now()
	errCh := make(chan error, 1)
	go func() {
		for off := 0; off < len(payload); {
			end := off + 16*1024
			if end > len(payload) {
				end = len(payload)
			}
			_, wErr := conn.Write(payload[off:end])
			if wErr != nil {
				errCh <- wErr
				return
			}
			off = end
		}
		errCh <- nil
	}()

	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if wErr := <-errCh; wErr != nil {
		t.Fatalf("Write: %v", wErr)
	}
	elapsed := time.Since(start)
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed payload mismatch")
	}
	if elapsed < 300*time.Millisecond {
		t.Fatalf("rate limiter allowed 48 KiB at 32 KiB/s too fast: %v", elapsed)
	}
}

func TestTunnelHalfClosePreservesServerResponse(t *testing.T) {
	// Case 1: Upstream TCP server calls io.ReadAll; when WS client closes cleanly,
	// tunnel calls tcpConn.CloseWrite() so upstream sees clean EOF (not ECONNRESET) and full payload.
	upstreamGot := make(chan string, 1)
	upstreamErr := make(chan error, 1)
	var lc net.ListenConfig
	ln1, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln1.Close() })
	go func() {
		c, err := ln1.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		req, rErr := io.ReadAll(c)
		upstreamGot <- string(req)
		upstreamErr <- rErr
	}()

	// Case 2: Upstream TCP server writes payload then immediately closes (EOF);
	// WS client must receive all bytes before clean StatusNormalClosure.
	ln2, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln2.Close() })
	go func() {
		c, err := ln2.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "ack:upstream-eof")
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = c.Close()
	}()

	sb := &sandbox.Sandbox{ID: "sbx_555555555555", State: sandbox.StateRunning, IPAddr: "10.88.0.9"}
	store := newFakeSandboxStore(sb)
	ts, _ := newTestPortsHTTPServer(t, ports.Options{
		Sandboxes: store,
		PIDFinder: &fakePIDFinder{pid: 1},
		Dial: func(ctx context.Context, _, addr string) (net.Conn, error) {
			var d net.Dialer
			if strings.HasSuffix(addr, ":8081") {
				return d.DialContext(ctx, "tcp4", ln2.Addr().String())
			}
			return d.DialContext(ctx, "tcp4", ln1.Addr().String())
		},
	})
	cli, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}

	// Verify Case 1 via raw RFC6455 close frame after binary write.
	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	d := &net.Dialer{Timeout: 2 * time.Second}
	rawConn, err := d.DialContext(t.Context(), "tcp", u.Host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rawConn.Close() }()
	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	reqStr := fmt.Sprintf(
		"GET /v1/sandboxes/%s/ports/8080/tunnel HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		sb.ID, u.Host, wsKey,
	)
	if _, err := io.WriteString(rawConn, reqStr); err != nil {
		t.Fatal(err)
	}
	var hdrBuf bytes.Buffer
	tmp := make([]byte, 1)
	for !strings.HasSuffix(hdrBuf.String(), "\r\n\r\n") {
		if _, err := rawConn.Read(tmp); err != nil {
			t.Fatal(err)
		}
		hdrBuf.Write(tmp)
	}
	sum := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if !strings.Contains(hdrBuf.String(), "101 Switching Protocols") || !strings.Contains(hdrBuf.String(), base64.StdEncoding.EncodeToString(sum[:])) {
		t.Fatalf("unexpected WS handshake: %s", hdrBuf.String())
	}
	writeMaskedFrame := func(opcode byte, payload []byte) {
		var mask [4]byte
		_, _ = rand.Read(mask[:])
		var frame bytes.Buffer
		frame.WriteByte(0x80 | opcode)
		frame.WriteByte(0x80 | byte(len(payload)))
		frame.Write(mask[:])
		for i, b := range payload {
			frame.WriteByte(b ^ mask[i%4])
		}
		if _, err := rawConn.Write(frame.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	writeMaskedFrame(0x2, []byte("hello-half-close"))
	closePayload := make([]byte, 2)
	binary.BigEndian.PutUint16(closePayload, uint16(websocket.StatusNormalClosure))
	writeMaskedFrame(0x8, closePayload)

	select {
	case got := <-upstreamGot:
		if got != "hello-half-close" {
			t.Fatalf("upstream got %q, want hello-half-close", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for upstream TCP EOF")
	}
	if uErr := <-upstreamErr; uErr != nil {
		t.Fatalf("upstream ReadAll error=%v, want nil (clean FIN)", uErr)
	}

	// Verify Case 2: upstream EOF flushes all data frames cleanly before StatusNormalClosure.
	c2, ws2, err := cli.DialPortTunnel(t.Context(), sb.ID, 8081, client.PortTunnelOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close(); _ = ws2.CloseNow() }()
	got2, err := io.ReadAll(c2)
	if err != nil {
		t.Fatalf("ReadAll from upstream-EOF tunnel: %v", err)
	}
	if string(got2) != "ack:upstream-eof" {
		t.Fatalf("upstream-EOF tunnel = %q, want ack:upstream-eof", string(got2))
	}
}
