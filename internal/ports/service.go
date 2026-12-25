package ports

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/jklqw/strata/internal/sandbox"
)

// SandboxStore provides sandbox lookup and activity updates for port discovery/tunneling.
type SandboxStore interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	TouchActivity(ctx context.Context, id string, at time.Time) error
}

// InitPIDFinder returns the verified PID 1 of a running sandbox's strata-init process.
type InitPIDFinder interface {
	VerifiedInitPID(ctx context.Context, sandboxID string) (int, error)
}

// DialFunc dials the resolved sandbox DB IP:port cleanly (injectable in unit tests).
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Options configures the ports discovery and TCP-over-WebSocket tunnel Service.
type Options struct {
	Sandboxes            SandboxStore
	PIDFinder            InitPIDFinder
	ProcRoot             string
	DialTimeout          time.Duration
	IdleTimeout          time.Duration
	MaxTunnelsPerSandbox int
	MaxBytesPerSec       int64
	ActivityDebounce     time.Duration
	Dial                 DialFunc
	Logger               *slog.Logger
}

type activeTunnel struct {
	id     string
	cancel context.CancelFunc
	tcp    net.Conn
	ws     *websocket.Conn
}

// Service handles /proc/<init-pid>/net/{tcp,tcp6} discovery and secure TCP-over-WebSocket proxying.
type Service struct {
	sandboxes            SandboxStore
	pidFinder            InitPIDFinder
	procRoot             string
	dialTimeout          time.Duration
	idleTimeout          time.Duration
	maxTunnelsPerSandbox int
	maxBytesPerSec       int64
	activityDebounce     time.Duration
	dial                 DialFunc
	logger               *slog.Logger
	autoThaw             func(ctx context.Context, sandboxID string) error

	mu     sync.Mutex
	closed bool
	active map[string]map[string]*activeTunnel
}

// SetAutoThaw registers an optional callback that thaws a paused sandbox before port discovery/tunneling.
func (s *Service) SetAutoThaw(fn func(ctx context.Context, sandboxID string) error) {
	s.autoThaw = fn
}

// NewService constructs a ports discovery & tunnel Service.
func NewService(opts Options) (*Service, error) {
	if opts.Sandboxes == nil || opts.PIDFinder == nil {
		return nil, errors.New("ports service requires sandboxes store and PID finder")
	}
	procRoot := strings.TrimSpace(opts.ProcRoot)
	if procRoot == "" {
		procRoot = "/proc"
	}
	dialTO := opts.DialTimeout
	if dialTO <= 0 {
		dialTO = DefaultDialTimeout
	}
	idleTO := opts.IdleTimeout
	if idleTO <= 0 {
		idleTO = DefaultIdleTimeout
	}
	maxTunnels := opts.MaxTunnelsPerSandbox
	if maxTunnels <= 0 {
		maxTunnels = DefaultMaxTunnelsPerSandbox
	}
	maxBps := opts.MaxBytesPerSec
	if maxBps <= 0 {
		maxBps = DefaultMaxBytesPerSec
	}
	debounce := opts.ActivityDebounce
	if debounce <= 0 {
		debounce = DefaultActivityDebounce
	}
	dialFn := opts.Dial
	if dialFn == nil {
		d := &net.Dialer{Timeout: dialTO}
		dialFn = d.DialContext
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	return &Service{
		sandboxes:            opts.Sandboxes,
		pidFinder:            opts.PIDFinder,
		procRoot:             procRoot,
		dialTimeout:          dialTO,
		idleTimeout:          idleTO,
		maxTunnelsPerSandbox: maxTunnels,
		maxBytesPerSec:       maxBps,
		activityDebounce:     debounce,
		dial:                 dialFn,
		logger:               logger,
		active:               make(map[string]map[string]*activeTunnel),
	}, nil
}

// ParsePort strictly validates a decimal TCP port string in range [1, 65535].
func ParsePort(raw string) (uint16, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, fmt.Errorf("%w: port is required", ErrInvalidPort)
	}
	v, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || v < 1 || v > 65535 {
		return 0, fmt.Errorf("%w: %q must be between 1 and 65535", ErrInvalidPort, raw)
	}
	return uint16(v), nil // #nosec G115 -- range checked 1..65535
}

// Discover reads listening TCP/TCP6 sockets from /proc/<init-pid>/net/{tcp,tcp6} after verifying strata-init identity.
func (s *Service) Discover(ctx context.Context, sandboxID string) ([]ListeningPort, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	if sb.State == sandbox.StatePaused && s.autoThaw != nil {
		if tErr := s.autoThaw(ctx, sandboxID); tErr == nil {
			sb.State = sandbox.StateRunning
		}
	}
	if sb.State != sandbox.StateRunning {
		return nil, fmt.Errorf("%w: sandbox %s is %s", ErrSandboxNotRunning, sandboxID, sb.State)
	}
	pid, err := s.pidFinder.VerifiedInitPID(ctx, sandboxID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSandboxNotRunning, err)
	}
	list, err := DiscoverPorts(s.procRoot, pid, sb)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []ListeningPort{}
	}
	return list, nil
}

// ResolveSandboxDialTarget resolves ONLY the sandbox's own persisted DB IPv4 address + validated port.
// Never uses any host/IP supplied by the client.
func ResolveSandboxDialTarget(sb *sandbox.Sandbox, port uint16) (string, error) {
	if sb == nil {
		return "", fmt.Errorf("%w: missing sandbox", ErrSandboxNotRunning)
	}
	if sb.State != sandbox.StateRunning {
		return "", fmt.Errorf("%w: sandbox %s is %s", ErrSandboxNotRunning, sb.ID, sb.State)
	}
	if port < 1 {
		return "", fmt.Errorf("%w: port must be >= 1", ErrInvalidPort)
	}
	rawIP := strings.TrimSpace(sb.IPAddr)
	if rawIP == "" {
		return "", fmt.Errorf("%w: sandbox %s has no IP assigned", ErrNoSandboxIP, sb.ID)
	}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil || !addr.IsValid() {
		return "", fmt.Errorf("%w: invalid DB IP %q", ErrNoSandboxIP, rawIP)
	}
	addr = addr.Unmap()
	if !addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() || addr.IsMulticast() {
		return "", fmt.Errorf("%w: sandbox IP %s rejected as unsafe target", ErrForbiddenTarget, addr.String())
	}
	return netip.AddrPortFrom(addr, port).String(), nil
}

// ServeTunnel validates the port & sandbox DB IP, dials the sandbox TCP port directly, upgrades to WebSocket,
// and runs a bidirectional, rate-limited, half-close-preserving proxy until completion, idle timeout, or sandbox stop.
func (s *Service) ServeTunnel(w http.ResponseWriter, r *http.Request, sandboxID, portRaw string, customIdle time.Duration) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	port, err := ParsePort(portRaw)
	if err != nil {
		return err
	}
	// Reject any attempt by a caller to pass a destination host/IP override query parameter.
	q := r.URL.Query()
	for _, forbiddenKey := range []string{"host", "ip", "addr", "address", "target", "dest", "dst"} {
		if q.Has(forbiddenKey) {
			return fmt.Errorf("%w: forbidden parameter %q", ErrForbiddenTarget, forbiddenKey)
		}
	}

	sb, err := s.sandboxes.Get(r.Context(), sandboxID)
	if err != nil {
		return err
	}
	if sb.State == sandbox.StatePaused && s.autoThaw != nil {
		if tErr := s.autoThaw(r.Context(), sandboxID); tErr == nil {
			sb.State = sandbox.StateRunning
		}
	}
	dialAddr, err := ResolveSandboxDialTarget(sb, port)
	if err != nil {
		return err
	}

	idleTimeout := s.idleTimeout
	if customIdle > 0 {
		idleTimeout = min(customIdle, MaxIdleTimeout)
	}

	tunID := newTunnelID()
	if err := s.reserveSlot(sandboxID, tunID); err != nil {
		return err
	}
	slotReleased := false
	release := func() {
		if !slotReleased {
			slotReleased = true
			s.releaseSlot(sandboxID, tunID)
		}
	}

	dialCtx, dialCancel := context.WithTimeout(r.Context(), s.dialTimeout)
	tcpConn, dErr := s.dial(dialCtx, "tcp4", dialAddr)
	dialCancel()
	if dErr != nil {
		release()
		return fmt.Errorf("%w: %w", ErrDialFailed, dErr)
	}

	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		_ = tcpConn.Close()
		release()
		return nil // websocket.Accept already wrote HTTP error response
	}
	wsConn.SetReadLimit(256 << 10)

	connCtx, cancelConn := context.WithCancel(context.Background())
	tun := &activeTunnel{
		id:     tunID,
		cancel: cancelConn,
		tcp:    tcpConn,
		ws:     wsConn,
	}
	if !s.attachTunnel(sandboxID, tun) {
		cancelConn()
		_ = tcpConn.Close()
		_ = wsConn.Close(websocket.StatusGoingAway, "sandbox stopping")
		release()
		return nil
	}

	s.touchActivityNow(sandboxID)
	s.runProxy(connCtx, cancelConn, sandboxID, tcpConn, wsConn, idleTimeout)
	release()
	return nil
}

func (s *Service) runProxy(
	connCtx context.Context,
	cancelConn context.CancelFunc,
	sandboxID string,
	tcpConn net.Conn,
	wsConn *websocket.Conn,
	idleTimeout time.Duration,
) {
	defer cancelConn()
	defer func() { _ = tcpConn.Close() }()

	inLimiter := newTokenBucket(float64(s.maxBytesPerSec), float64(s.maxBytesPerSec), nil)
	outLimiter := newTokenBucket(float64(s.maxBytesPerSec), float64(s.maxBytesPerSec), nil)

	var lastTouch atomic.Int64
	lastTouch.Store(time.Now().UnixNano())

	idleTimer := time.AfterFunc(idleTimeout, func() {
		cancelConn()
		_ = wsConn.Close(websocket.StatusGoingAway, "tunnel idle timeout")
		_ = tcpConn.Close()
	})
	defer idleTimer.Stop()

	bump := func() {
		idleTimer.Reset(idleTimeout)
		nowNS := time.Now().UnixNano()
		prev := lastTouch.Load()
		if nowNS-prev >= s.activityDebounce.Nanoseconds() && lastTouch.CompareAndSwap(prev, nowNS) {
			s.touchActivityNow(sandboxID)
		}
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// 1. WebSocket -> TCP (sandbox). On clean WS close/EOF, perform half-close (CloseWrite)
	// so the sandbox TCP endpoint can finish sending any queued response before closing.
	go func() {
		defer wg.Done()
		for {
			msgType, payload, err := wsConn.Read(connCtx)
			if err != nil {
				var ce websocket.CloseError
				if errors.Is(err, io.EOF) || (errors.As(err, &ce) && (ce.Code == websocket.StatusNormalClosure || ce.Code == websocket.StatusGoingAway)) {
					closeWriteTCP(tcpConn)
				} else {
					_ = tcpConn.Close()
				}
				return
			}
			if msgType != websocket.MessageBinary && msgType != websocket.MessageText {
				continue
			}
			if len(payload) > 0 {
				if err := inLimiter.Wait(connCtx, float64(len(payload))); err != nil {
					return
				}
				if err := writeFull(tcpConn, payload); err != nil {
					return
				}
				bump()
			}
		}
	}()

	// 2. TCP (sandbox) -> WebSocket (client).
	go func() {
		defer wg.Done()
		buf := make([]byte, DefaultChunkBytes)
		for {
			n, err := tcpConn.Read(buf)
			if n > 0 {
				if wErr := outLimiter.Wait(connCtx, float64(n)); wErr != nil {
					return
				}
				if wErr := wsConn.Write(connCtx, websocket.MessageBinary, buf[:n]); wErr != nil {
					return
				}
				bump()
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = wsConn.Close(websocket.StatusNormalClosure, "upstream EOF")
				} else {
					_ = wsConn.Close(websocket.StatusGoingAway, "upstream closed")
				}
				return
			}
		}
	}()

	wg.Wait()
	_ = wsConn.CloseNow()
}

// CloseSandbox tears down all active TCP tunnels for sandboxID immediately (registered as Controller stop hook).
func (s *Service) CloseSandbox(sandboxID string) {
	s.mu.Lock()
	m := s.active[sandboxID]
	tunnels := make([]*activeTunnel, 0, len(m))
	for _, t := range m {
		if t != nil {
			tunnels = append(tunnels, t)
		}
	}
	delete(s.active, sandboxID)
	s.mu.Unlock()

	for _, t := range tunnels {
		if t.cancel != nil {
			t.cancel()
		}
		if t.tcp != nil {
			_ = t.tcp.Close()
		}
		if t.ws != nil {
			_ = t.ws.Close(websocket.StatusGoingAway, "sandbox stopped")
		}
	}
}

// Close tears down all active tunnels across all sandboxes during daemon shutdown.
func (s *Service) Close() error {
	s.mu.Lock()
	s.closed = true
	ids := make([]string, 0, len(s.active))
	for id := range s.active {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.CloseSandbox(id)
	}
	return nil
}

func (s *Service) reserveSlot(sandboxID, tunID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return fmt.Errorf("%w: ports service is closed", ErrSandboxNotRunning)
	}
	m := s.active[sandboxID]
	if m == nil {
		m = make(map[string]*activeTunnel)
		s.active[sandboxID] = m
	}
	if len(m) >= s.maxTunnelsPerSandbox {
		return fmt.Errorf("%w: cap=%d", ErrTooManyTunnels, s.maxTunnelsPerSandbox)
	}
	m[tunID] = nil
	return nil
}

func (s *Service) attachTunnel(sandboxID string, t *activeTunnel) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	m := s.active[sandboxID]
	if m == nil {
		return false
	}
	if _, ok := m[t.id]; !ok {
		return false
	}
	m[t.id] = t
	return true
}

func (s *Service) releaseSlot(sandboxID, tunID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.active[sandboxID]; m != nil {
		delete(m, tunID)
		if len(m) == 0 {
			delete(s.active, sandboxID)
		}
	}
}

func (s *Service) touchActivityNow(sandboxID string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_ = s.sandboxes.TouchActivity(ctx, sandboxID, time.Now().UTC())
}

func closeWriteTCP(conn net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := conn.(halfCloser); ok {
		_ = hc.CloseWrite()
		return
	}
	_ = conn.Close()
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func newTunnelID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "tun_" + hex.EncodeToString(b[:])
}
