package net

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultDNSPort is the standard DNS service port.
	DefaultDNSPort = 53
	// DefaultDNSQPS is the sustained per-sandbox query rate limit.
	DefaultDNSQPS = 30.0
	// DefaultDNSBurst is the token-bucket burst allowance per sandbox IP.
	DefaultDNSBurst = 60.0
	// DefaultDNSTimeout is the per-upstream query timeout.
	DefaultDNSTimeout = 2 * time.Second

	maxDNSWorkers   = 128
	maxUDPQuerySize = 4096
	maxTCPQuerySize = 65535
	maxTrackedIPs   = 65536
)

// DNSOptions configures the host-local forwarding DNS resolver.
type DNSOptions struct {
	Range     NetworkRange
	ListenIP  netip.Addr // defaults to Range.GatewayIP
	Port      int        // defaults to 53 (or 0 for ephemeral test port)
	AllowZero bool       // allow Port == 0 for tests
	Upstreams []string
	RateQPS   float64
	RateBurst float64
	Timeout   time.Duration
	Logger    *slog.Logger
}

// DNSStats exposes atomic counters for observability and testing.
type DNSStats struct {
	Forwarded        uint64
	DroppedSource    uint64
	DroppedRateLimit uint64
	DroppedMalformed uint64
	UpstreamErrors   uint64
}

type tokenBucket struct {
	tokens   float64
	lastTime time.Time
}

// DNSForwarder listens exclusively on the gateway IP (UDP+TCP), enforces source CIDR and
// per-sandbox token-bucket rate limits, and forwards valid queries to configured upstreams.
type DNSForwarder struct {
	netRange  NetworkRange
	listenIP  netip.Addr
	port      int
	upstreams []string
	rateQPS   float64
	rateBurst float64
	timeout   time.Duration
	logger    *slog.Logger

	udpConn *net.UDPConn
	tcpLn   *net.TCPListener

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	sem    chan struct{}

	bucketMu sync.Mutex
	buckets  map[netip.Addr]*tokenBucket

	forwarded        atomic.Uint64
	droppedSource    atomic.Uint64
	droppedRateLimit atomic.Uint64
	droppedMalformed atomic.Uint64
	upstreamErrors   atomic.Uint64

	closeOnce sync.Once
}

// StartDNSForwarder binds UDP+TCP listeners exclusively to ListenIP (never 0.0.0.0) and starts serving.
func StartDNSForwarder(opts DNSOptions) (*DNSForwarder, error) {
	if opts.Range.UsableCount == 0 {
		return nil, fmt.Errorf("%w: DNS forwarder requires valid network range", ErrInvalidConfig)
	}
	listenIP := opts.ListenIP
	if !listenIP.IsValid() {
		listenIP = opts.Range.GatewayIP
	}
	listenIP = listenIP.Unmap()
	if !listenIP.Is4() || listenIP.IsUnspecified() {
		return nil, fmt.Errorf("%w: DNS listen IP must be an explicit non-wildcard IPv4 address (got %v)", ErrInvalidConfig, listenIP)
	}

	port := opts.Port
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("%w: invalid DNS port %d", ErrInvalidConfig, port)
	}
	if port == 0 && !opts.AllowZero {
		port = DefaultDNSPort
	}

	upstreams, err := normalizeUpstreams(opts.Upstreams)
	if err != nil {
		return nil, err
	}

	qps := opts.RateQPS
	if qps <= 0 {
		qps = DefaultDNSQPS
	}
	burst := opts.RateBurst
	if burst <= 0 {
		burst = DefaultDNSBurst
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultDNSTimeout
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	udpAddr := net.UDPAddrFromAddrPort(netip.AddrPortFrom(listenIP, uint16(port))) // #nosec G115 -- validated 0..65535
	udpConn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen DNS UDP %s: %w", udpAddr.String(), err)
	}

	boundUDP := udpConn.LocalAddr().(*net.UDPAddr)
	tcpPort := port
	if tcpPort == 0 {
		tcpPort = boundUDP.Port
	}
	tcpAddr := net.TCPAddrFromAddrPort(netip.AddrPortFrom(listenIP, uint16(tcpPort))) // #nosec G115 -- validated 0..65535
	tcpLn, err := net.ListenTCP("tcp4", tcpAddr)
	if err != nil {
		_ = udpConn.Close()
		return nil, fmt.Errorf("listen DNS TCP %s: %w", tcpAddr.String(), err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	f := &DNSForwarder{
		netRange:  opts.Range,
		listenIP:  listenIP,
		port:      boundUDP.Port,
		upstreams: upstreams,
		rateQPS:   qps,
		rateBurst: burst,
		timeout:   timeout,
		logger:    logger,
		udpConn:   udpConn,
		tcpLn:     tcpLn,
		ctx:       ctx,
		cancel:    cancel,
		sem:       make(chan struct{}, maxDNSWorkers),
		buckets:   make(map[netip.Addr]*tokenBucket),
	}

	f.wg.Add(2)
	go f.serveUDP()
	go f.serveTCP()
	return f, nil
}

// ListenAddr returns the bound host:port address for UDP/TCP DNS queries.
func (f *DNSForwarder) ListenAddr() netip.AddrPort {
	return netip.AddrPortFrom(f.listenIP, uint16(f.port)) // #nosec G115 -- validated 0..65535
}

// Stats returns a snapshot of DNS forwarding and drop counters.
func (f *DNSForwarder) Stats() DNSStats {
	return DNSStats{
		Forwarded:        f.forwarded.Load(),
		DroppedSource:    f.droppedSource.Load(),
		DroppedRateLimit: f.droppedRateLimit.Load(),
		DroppedMalformed: f.droppedMalformed.Load(),
		UpstreamErrors:   f.upstreamErrors.Load(),
	}
}

// IsAllowedClient reports whether src is an allocatable sandbox IP within the managed subnet.
func (f *DNSForwarder) IsAllowedClient(src netip.Addr) bool {
	return f.netRange.ContainsAllocatable(src)
}

// Close stops listeners and waits for active forwarding workers to exit.
func (f *DNSForwarder) Close() error {
	var closeErr error
	f.closeOnce.Do(func() {
		f.cancel()
		var errs []error
		if f.udpConn != nil {
			errs = append(errs, f.udpConn.Close())
		}
		if f.tcpLn != nil {
			errs = append(errs, f.tcpLn.Close())
		}
		f.wg.Wait()
		closeErr = errors.Join(errs...)
	})
	return closeErr
}

func (f *DNSForwarder) allowRate(src netip.Addr) bool {
	src = src.Unmap()
	now := time.Now()
	f.bucketMu.Lock()
	defer f.bucketMu.Unlock()

	if len(f.buckets) >= maxTrackedIPs {
		for k, b := range f.buckets {
			if now.Sub(b.lastTime) > 2*time.Minute {
				delete(f.buckets, k)
			}
		}
		if len(f.buckets) >= maxTrackedIPs {
			clear(f.buckets)
		}
	}

	tb, ok := f.buckets[src]
	if !ok {
		f.buckets[src] = &tokenBucket{
			tokens:   f.rateBurst - 1.0,
			lastTime: now,
		}
		return true
	}
	elapsed := now.Sub(tb.lastTime).Seconds()
	if elapsed > 0 {
		tb.tokens += elapsed * f.rateQPS
		if tb.tokens > f.rateBurst {
			tb.tokens = f.rateBurst
		}
		tb.lastTime = now
	}
	if tb.tokens < 1.0 {
		return false
	}
	tb.tokens -= 1.0
	return true
}

func (f *DNSForwarder) serveUDP() {
	defer f.wg.Done()
	buf := make([]byte, maxUDPQuerySize)
	for {
		n, srcAddr, err := f.udpConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if f.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if !f.IsAllowedClient(srcAddr.Addr()) {
			f.droppedSource.Add(1)
			continue
		}
		if n < 12 || !isDNSQueryHeader(buf[:n]) {
			f.droppedMalformed.Add(1)
			continue
		}
		if !f.allowRate(srcAddr.Addr()) {
			f.droppedRateLimit.Add(1)
			continue
		}

		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		select {
		case f.sem <- struct{}{}:
			f.wg.Add(1)
			go func(query []byte, peer netip.AddrPort) {
				defer f.wg.Done()
				defer func() { <-f.sem }()
				f.handleUDPPacket(query, peer)
			}(pkt, srcAddr)
		default:
			f.droppedRateLimit.Add(1)
		}
	}
}

func (f *DNSForwarder) handleUDPPacket(query []byte, peer netip.AddrPort) {
	resp, err := f.forwardUDP(f.ctx, query)
	if err != nil {
		f.upstreamErrors.Add(1)
		resp = makeServFailResponse(query)
	} else {
		f.forwarded.Add(1)
	}
	if len(resp) == 0 {
		return
	}
	_, _ = f.udpConn.WriteToUDPAddrPort(resp, peer)
}

func (f *DNSForwarder) serveTCP() {
	defer f.wg.Done()
	for {
		conn, err := f.tcpLn.AcceptTCP()
		if err != nil {
			if f.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		raddr, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			_ = conn.Close()
			continue
		}
		peerAP := raddr.AddrPort()
		if !f.IsAllowedClient(peerAP.Addr()) {
			f.droppedSource.Add(1)
			_ = conn.Close()
			continue
		}

		select {
		case f.sem <- struct{}{}:
			f.wg.Add(1)
			go func(c *net.TCPConn, clientIP netip.Addr) {
				defer f.wg.Done()
				defer func() { <-f.sem }()
				f.handleTCPConn(c, clientIP)
			}(conn, peerAP.Addr())
		default:
			f.droppedRateLimit.Add(1)
			_ = conn.Close()
		}
	}
}

func (f *DNSForwarder) handleTCPConn(conn *net.TCPConn, clientIP netip.Addr) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen < 12 || msgLen > maxTCPQuerySize {
		f.droppedMalformed.Add(1)
		return
	}
	query := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, query); err != nil {
		return
	}
	if !isDNSQueryHeader(query) {
		f.droppedMalformed.Add(1)
		return
	}
	if !f.allowRate(clientIP) {
		f.droppedRateLimit.Add(1)
		return
	}

	resp, err := f.forwardTCP(f.ctx, query)
	if err != nil {
		f.upstreamErrors.Add(1)
		resp = makeServFailResponse(query)
	} else {
		f.forwarded.Add(1)
	}
	if len(resp) == 0 || len(resp) > maxTCPQuerySize {
		return
	}

	var outLen [2]byte
	binary.BigEndian.PutUint16(outLen[:], uint16(len(resp))) // #nosec G115 -- bounded <= maxTCPQuerySize
	frame := make([]byte, 2+len(resp))
	copy(frame[:2], outLen[:])
	copy(frame[2:], resp)
	_, _ = conn.Write(frame)
}

func (f *DNSForwarder) forwardUDP(ctx context.Context, query []byte) ([]byte, error) {
	var lastErr error
	dialer := net.Dialer{Timeout: f.timeout}
	buf := make([]byte, maxUDPQuerySize)

	for _, up := range f.upstreams {
		c, err := dialer.DialContext(ctx, "udp", up)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(f.timeout))
		if _, err := c.Write(query); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		n, err := c.Read(buf)
		_ = c.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if n < 12 || buf[0] != query[0] || buf[1] != query[1] || (buf[2]&0x80) == 0 {
			lastErr = errors.New("invalid upstream UDP DNS response")
			continue
		}
		out := make([]byte, n)
		copy(out, buf[:n])
		return out, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no DNS upstreams configured")
	}
	return nil, lastErr
}

func (f *DNSForwarder) forwardTCP(ctx context.Context, query []byte) ([]byte, error) {
	var lastErr error
	dialer := net.Dialer{Timeout: f.timeout}

	for _, up := range f.upstreams {
		c, err := dialer.DialContext(ctx, "tcp", up)
		if err != nil {
			lastErr = err
			continue
		}
		_ = c.SetDeadline(time.Now().Add(f.timeout))

		frame := make([]byte, 2+len(query))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(query))) // #nosec G115 -- bounded <= maxTCPQuerySize
		copy(frame[2:], query)

		if _, err := c.Write(frame); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}

		var respLenBuf [2]byte
		if _, err := io.ReadFull(c, respLenBuf[:]); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		respLen := int(binary.BigEndian.Uint16(respLenBuf[:]))
		if respLen < 12 || respLen > maxTCPQuerySize {
			_ = c.Close()
			lastErr = errors.New("invalid upstream TCP DNS response length")
			continue
		}
		resp := make([]byte, respLen)
		if _, err := io.ReadFull(c, resp); err != nil {
			_ = c.Close()
			lastErr = err
			continue
		}
		_ = c.Close()
		if resp[0] != query[0] || resp[1] != query[1] || (resp[2]&0x80) == 0 {
			lastErr = errors.New("mismatched upstream TCP DNS response")
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no DNS upstreams configured")
	}
	return nil, lastErr
}

func isDNSQueryHeader(pkt []byte) bool {
	if len(pkt) < 12 {
		return false
	}
	// QR bit (0x80 of byte 2) must be 0 for a query.
	return (pkt[2] & 0x80) == 0
}

func makeServFailResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	// Preserve header ID, opcode, RD bit; set QR=1 and RCODE=2 (SERVFAIL); zero answer/auth/add counts.
	resp := make([]byte, 12)
	resp[0] = query[0]
	resp[1] = query[1]
	resp[2] = 0x80 | (query[2] & 0x79)
	resp[3] = 0x82 // RA=1, RCODE=2 (SERVFAIL)
	return resp
}

func normalizeUpstreams(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: at least one DNS upstream is required", ErrInvalidConfig)
	}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(trimmed); err == nil {
			out = append(out, ap.String())
			continue
		}
		if addr, err := netip.ParseAddr(trimmed); err == nil {
			out = append(out, netip.AddrPortFrom(addr.Unmap(), DefaultDNSPort).String())
			continue
		}
		return nil, fmt.Errorf("%w: invalid DNS upstream %q", ErrInvalidConfig, entry)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one valid DNS upstream is required", ErrInvalidConfig)
	}
	return out, nil
}
