package pty

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jklqw/strata/internal/logs"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
)

const (
	// DefaultCols is the initial terminal width if unspecified.
	DefaultCols uint16 = 80
	// DefaultRows is the initial terminal height if unspecified.
	DefaultRows uint16 = 24
	// MaxCols caps allowed terminal columns.
	MaxCols uint16 = 1000
	// MaxRows caps allowed terminal rows.
	MaxRows uint16 = 500
	// DefaultSessionGrace is how long a detached PTY stays alive awaiting client reconnect.
	DefaultSessionGrace = 60 * time.Second
	// MaxSessionGrace bounds configurable per-session reconnect grace duration.
	MaxSessionGrace = 600 * time.Second
	// DefaultMaxSessionsPerSandbox bounds concurrent interactive PTY sessions per sandbox.
	DefaultMaxSessionsPerSandbox = 4
	// DefaultInputBytesPerSec caps client stdin throughput per session.
	DefaultInputBytesPerSec float64 = 64 * 1024
	// DefaultInputMsgsPerSec caps incoming client WebSocket control/data messages per second.
	DefaultInputMsgsPerSec float64 = 250
	// DefaultOutputBytesPerSec caps PTY output throughput forwarded to clients.
	DefaultOutputBytesPerSec float64 = 2 * 1024 * 1024
	// DefaultRingBufferBytes retains recent terminal output across reconnects.
	DefaultRingBufferBytes = 256 * 1024
	// MaxWSMessageBytes caps incoming WebSocket frame size.
	MaxWSMessageBytes int64 = 64 * 1024
	// MaxCmdArgs caps command arguments for interactive terminal processes.
	MaxCmdArgs = 64
)

var (
	// ErrInvalidRequest indicates malformed query/payload parameters on a terminal connection.
	ErrInvalidRequest = errors.New("invalid terminal request")
	// ErrSessionNotFound indicates the requested session_id does not exist or has expired.
	ErrSessionNotFound = errors.New("terminal session not found")
	// ErrTooManySessions indicates the sandbox already reached MaxSessionsPerSandbox.
	ErrTooManySessions = errors.New("maximum concurrent terminal sessions reached for sandbox")

	termRegex      = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,64}$`)
	sessionIDRegex = regexp.MustCompile(`^pty_[a-f0-9]{16}$`)

	allowedSignals = map[string]syscall.Signal{
		"SIGINT":   syscall.SIGINT,
		"SIGTERM":  syscall.SIGTERM,
		"SIGHUP":   syscall.SIGHUP,
		"SIGQUIT":  syscall.SIGQUIT,
		"SIGSTOP":  syscall.SIGSTOP,
		"SIGCONT":  syscall.SIGCONT,
		"SIGWINCH": syscall.SIGWINCH,
		"SIGKILL":  syscall.SIGKILL,
	}
)

// SandboxStore abstracts sandbox inspection and activity tracking for PTY terminals.
type SandboxStore interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	TouchActivity(ctx context.Context, id string, at time.Time) error
}

// Runner abstracts interactive runtime PTY process creation.
type Runner interface {
	ExecPTY(ctx context.Context, sandboxID string, opts runtime.PTYOptions) (runtime.PTYSession, error)
}

// AuditRecorder persists sanitized terminal session audit records.
type AuditRecorder interface {
	RecordExecAudit(ctx context.Context, entry logs.AuditEntry) error
}

// Options configures the PTY terminal Service.
type Options struct {
	Sandboxes             SandboxStore
	Runner                Runner
	Audit                 AuditRecorder
	MaxSessionsPerSandbox int
	DefaultSessionGrace   time.Duration
	MaxSessionGrace       time.Duration
	InputBytesPerSec      float64
	InputMsgsPerSec       float64
	OutputBytesPerSec     float64
	InputWaitCap          time.Duration
	RingBufferBytes       int
	ActivityDebounce      time.Duration
	Logger                *slog.Logger
}

// ConnectParams specifies validated WebSocket terminal open/reconnect parameters.
type ConnectParams struct {
	SandboxID    string
	OwnerID      string
	Who          string
	SessionID    string
	Args         []string
	Env          []string
	Cwd          string
	User         string
	Cols         uint16
	Rows         uint16
	SessionGrace time.Duration
}

// ClientMessage models incoming WebSocket frames from terminal clients (§9.7).
type ClientMessage struct {
	Type   string `json:"type"`
	Data   []byte `json:"data,omitempty"`
	Text   string `json:"text,omitempty"`
	Cols   uint16 `json:"cols,omitempty"`
	Rows   uint16 `json:"rows,omitempty"`
	Signal string `json:"signal,omitempty"`
	ID     string `json:"id,omitempty"`
}

// ServerMessage models outgoing WebSocket frames emitted by stratad to terminal clients (§9.7).
type ServerMessage struct {
	Type       string    `json:"type"`
	SessionID  string    `json:"session_id,omitempty"`
	Cols       uint16    `json:"cols,omitempty"`
	Rows       uint16    `json:"rows,omitempty"`
	Reattached bool      `json:"reattached,omitempty"`
	Data       []byte    `json:"data,omitempty"`
	Replay     bool      `json:"replay,omitempty"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	ID         string    `json:"id,omitempty"`
	Code       string    `json:"code,omitempty"`
	Message    string    `json:"message,omitempty"`
	TS         time.Time `json:"ts"`
}

// Service manages interactive PTY terminal sessions, grace windows, limits, and teardown.
type Service struct {
	sandboxes      SandboxStore
	runner         Runner
	audit          AuditRecorder
	maxSessions    int
	defaultGrace   time.Duration
	maxGrace       time.Duration
	inBytesPerSec  float64
	inMsgsPerSec   float64
	outBytesPerSec float64
	inputWaitCap   time.Duration
	ringBytes      int
	actDebounce    time.Duration
	logger         *slog.Logger
	autoThaw       func(ctx context.Context, sandboxID string) error

	mu       sync.Mutex
	sessions map[string]map[string]*Session
	reserved map[string]int
	closed   bool
}

// SetAutoThaw registers an optional callback that thaws a paused sandbox before PTY attach (S074).
func (s *Service) SetAutoThaw(fn func(ctx context.Context, sandboxID string) error) {
	s.autoThaw = fn
}

// NewService creates a validated PTY Service.
func NewService(opts Options) (*Service, error) {
	if opts.Sandboxes == nil {
		return nil, errors.New("pty service requires non-nil SandboxStore")
	}
	if opts.Runner == nil {
		return nil, errors.New("pty service requires non-nil Runner")
	}
	maxSess := opts.MaxSessionsPerSandbox
	if maxSess <= 0 {
		maxSess = DefaultMaxSessionsPerSandbox
	}
	defGrace := opts.DefaultSessionGrace
	if defGrace < 0 {
		defGrace = DefaultSessionGrace
	} else if defGrace == 0 {
		defGrace = DefaultSessionGrace
	}
	maxGrace := opts.MaxSessionGrace
	if maxGrace <= 0 {
		maxGrace = MaxSessionGrace
	}
	if defGrace > maxGrace {
		defGrace = maxGrace
	}
	inBytes := opts.InputBytesPerSec
	if inBytes <= 0 {
		inBytes = DefaultInputBytesPerSec
	}
	inMsgs := opts.InputMsgsPerSec
	if inMsgs <= 0 {
		inMsgs = DefaultInputMsgsPerSec
	}
	outBytes := opts.OutputBytesPerSec
	if outBytes <= 0 {
		outBytes = DefaultOutputBytesPerSec
	}
	waitCap := opts.InputWaitCap
	if waitCap <= 0 {
		waitCap = 500 * time.Millisecond
	}
	ringBytes := opts.RingBufferBytes
	if ringBytes <= 0 {
		ringBytes = DefaultRingBufferBytes
	}
	actDeb := opts.ActivityDebounce
	if actDeb <= 0 {
		actDeb = 2 * time.Second
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		sandboxes:      opts.Sandboxes,
		runner:         opts.Runner,
		audit:          opts.Audit,
		maxSessions:    maxSess,
		defaultGrace:   defGrace,
		maxGrace:       maxGrace,
		inBytesPerSec:  inBytes,
		inMsgsPerSec:   inMsgs,
		outBytesPerSec: outBytes,
		inputWaitCap:   waitCap,
		ringBytes:      ringBytes,
		actDebounce:    actDeb,
		logger:         logger,
		sessions:       make(map[string]map[string]*Session),
		reserved:       make(map[string]int),
	}, nil
}

// ParseConnectParams validates HTTP query parameters for WS /v1/sandboxes/{id}/terminal against sb state.
func (s *Service) ParseConnectParams(ctx context.Context, sandboxID string, q url.Values) (*ConnectParams, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}

	sessionID := strings.TrimSpace(q.Get("session_id"))
	if sessionID != "" && !sessionIDRegex.MatchString(sessionID) {
		return nil, fmt.Errorf("%w: invalid session_id", ErrInvalidRequest)
	}

	cols := DefaultCols
	if rawCols := strings.TrimSpace(q.Get("cols")); rawCols != "" {
		v, err := strconv.ParseUint(rawCols, 10, 16)
		if err != nil || v == 0 || uint16(v) > MaxCols {
			return nil, fmt.Errorf("%w: cols must be between 1 and %d", ErrInvalidRequest, MaxCols)
		}
		cols = uint16(v)
	}

	rows := DefaultRows
	if rawRows := strings.TrimSpace(q.Get("rows")); rawRows != "" {
		v, err := strconv.ParseUint(rawRows, 10, 16)
		if err != nil || v == 0 || uint16(v) > MaxRows {
			return nil, fmt.Errorf("%w: rows must be between 1 and %d", ErrInvalidRequest, MaxRows)
		}
		rows = uint16(v)
	}

	grace := s.defaultGrace
	if rawGrace := strings.TrimSpace(q.Get("session_grace_s")); rawGrace != "" {
		v, err := strconv.Atoi(rawGrace)
		if err != nil || v < 0 || time.Duration(v)*time.Second > s.maxGrace {
			return nil, fmt.Errorf("%w: session_grace_s must be between 0 and %d", ErrInvalidRequest, int(s.maxGrace.Seconds()))
		}
		grace = time.Duration(v) * time.Second
	}

	cwd := strings.TrimSpace(q.Get("cwd"))
	if cwd != "" {
		if len(cwd) > 4096 || strings.ContainsAny(cwd, "\x00\r\n") || !strings.HasPrefix(cwd, "/") {
			return nil, fmt.Errorf("%w: cwd must be an absolute path without control characters", ErrInvalidRequest)
		}
		cwd = path.Clean(cwd)
	}

	term := strings.TrimSpace(q.Get("term"))
	if term == "" {
		term = "xterm-256color"
	} else if !termRegex.MatchString(term) {
		return nil, fmt.Errorf("%w: invalid term value", ErrInvalidRequest)
	}

	args := q["cmd"]
	if len(args) == 0 {
		args = []string{"/bin/bash"}
	} else {
		if len(args) > MaxCmdArgs {
			return nil, fmt.Errorf("%w: cmd exceeds max %d arguments", ErrInvalidRequest, MaxCmdArgs)
		}
		if strings.TrimSpace(args[0]) == "" {
			return nil, fmt.Errorf("%w: cmd[0] must not be empty", ErrInvalidRequest)
		}
		cleanArgs := make([]string, len(args))
		for i, a := range args {
			if strings.ContainsRune(a, '\x00') {
				return nil, fmt.Errorf("%w: cmd[%d] contains NUL byte", ErrInvalidRequest, i)
			}
			cleanArgs[i] = a
		}
		args = cleanArgs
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
		return nil, fmt.Errorf("%w: sandbox %s is in state %q (must be running)", sandbox.ErrConflict, sandboxID, sb.State)
	}

	resolvedUser, err := resolveTerminalUser(q.Get("user"), sb)
	if err != nil {
		return nil, err
	}

	return &ConnectParams{
		SandboxID:    sandboxID,
		OwnerID:      sb.OwnerID,
		Who:          logs.CallerWho(ctx),
		SessionID:    sessionID,
		Args:         args,
		Env:          []string{"TERM=" + term},
		Cwd:          cwd,
		User:         resolvedUser,
		Cols:         cols,
		Rows:         rows,
		SessionGrace: grace,
	}, nil
}

func resolveTerminalUser(raw string, sb *sandbox.Sandbox) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" || u == sb.Username {
		return strconv.FormatUint(uint64(sb.UID), 10) + ":" + strconv.FormatUint(uint64(sb.UID), 10), nil
	}
	if u == "root" {
		return "0:0", nil
	}
	uidStr, gidStr, hasColon := strings.Cut(u, ":")
	uid, err := strconv.ParseUint(uidStr, 10, 32)
	if err != nil || uid > 65534 {
		return "", fmt.Errorf("%w: invalid terminal user %q", ErrInvalidRequest, raw)
	}
	if !hasColon {
		return strconv.FormatUint(uid, 10) + ":" + strconv.FormatUint(uid, 10), nil
	}
	gid, err := strconv.ParseUint(gidStr, 10, 32)
	if err != nil || gid > 65534 {
		return "", fmt.Errorf("%w: invalid terminal group %q", ErrInvalidRequest, raw)
	}
	return strconv.FormatUint(uid, 10) + ":" + strconv.FormatUint(gid, 10), nil
}

// AcquireSession either creates a new interactive PTY session (enforcing MaxSessionsPerSandbox)
// or looks up an existing active/grace session when p.SessionID is non-empty.
func (s *Service) AcquireSession(ctx context.Context, p *ConnectParams) (*Session, bool, error) {
	if p == nil {
		return nil, false, ErrInvalidRequest
	}
	if p.SessionID != "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.closed {
			return nil, false, ErrSessionNotFound
		}
		byID := s.sessions[p.SandboxID]
		sess := byID[p.SessionID]
		if sess == nil || sess.isClosedOrExited() {
			return nil, false, fmt.Errorf("%w: session %s", ErrSessionNotFound, p.SessionID)
		}
		return sess, true, nil
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, false, fmt.Errorf("%w: terminal service closing", sandbox.ErrConflict)
	}
	activeCount := len(s.sessions[p.SandboxID]) + s.reserved[p.SandboxID]
	if activeCount >= s.maxSessions {
		s.mu.Unlock()
		return nil, false, fmt.Errorf("%w: limit %d", ErrTooManySessions, s.maxSessions)
	}
	s.reserved[p.SandboxID]++
	s.mu.Unlock()

	releaseReservation := func() {
		s.mu.Lock()
		if cur := s.reserved[p.SandboxID]; cur > 1 {
			s.reserved[p.SandboxID] = cur - 1
		} else {
			delete(s.reserved, p.SandboxID)
		}
		s.mu.Unlock()
	}

	ptySess, err := s.runner.ExecPTY(ctx, p.SandboxID, runtime.PTYOptions{
		ContainerID: p.SandboxID,
		Args:        p.Args,
		Env:         p.Env,
		Cwd:         p.Cwd,
		User:        p.User,
		Cols:        p.Cols,
		Rows:        p.Rows,
	})
	if err != nil {
		releaseReservation()
		return nil, false, err
	}

	sid, idErr := newSessionID()
	if idErr != nil {
		_ = ptySess.Close()
		releaseReservation()
		return nil, false, fmt.Errorf("generate session id: %w", idErr)
	}

	who := p.Who
	if who == "" {
		who = logs.CallerWho(ctx)
	}
	ownerID := p.OwnerID
	if ownerID == "" {
		if sb, gErr := s.sandboxes.Get(ctx, p.SandboxID); gErr == nil && sb != nil {
			ownerID = sb.OwnerID
		}
	}
	argv0, argc, argvSHA := logs.HashArgv(p.Args)

	sessCtx, sessCancel := context.WithCancel(context.Background())
	sess := &Session{
		id:          sid,
		sandboxID:   p.SandboxID,
		ownerID:     ownerID,
		who:         who,
		argv0:       argv0,
		argc:        argc,
		argvSHA:     argvSHA,
		sandboxUser: p.User,
		startedAt:   time.Now().UTC(),
		svc:         s,
		pty:         ptySess,
		grace:       p.SessionGrace,
		cols:        p.Cols,
		rows:        p.Rows,
		ctx:         sessCtx,
		cancel:      sessCancel,
		ring:        newRingBuffer(s.ringBytes),
		inBytes:     newTokenBucket(s.inBytesPerSec, s.inBytesPerSec*2, nil),
		inMsgs:      newTokenBucket(s.inMsgsPerSec, s.inMsgsPerSec*2, nil),
		outBytes:    newTokenBucket(s.outBytesPerSec, maxFloat(s.outBytesPerSec/4, 64*1024), nil),
		doneCh:      make(chan struct{}),
	}

	s.mu.Lock()
	if cur := s.reserved[p.SandboxID]; cur > 1 {
		s.reserved[p.SandboxID] = cur - 1
	} else {
		delete(s.reserved, p.SandboxID)
	}
	if s.closed {
		s.mu.Unlock()
		_ = ptySess.Close()
		sessCancel()
		close(sess.doneCh)
		return nil, false, fmt.Errorf("%w: terminal service closing", sandbox.ErrConflict)
	}
	if s.sessions[p.SandboxID] == nil {
		s.sessions[p.SandboxID] = make(map[string]*Session)
	}
	s.sessions[p.SandboxID][sid] = sess
	s.mu.Unlock()

	s.touchActivity(p.SandboxID, true)
	go sess.readLoop()
	return sess, false, nil
}

// ActiveCount returns the count of active/grace sessions currently tracked for sandboxID.
func (s *Service) ActiveCount(sandboxID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions[sandboxID]) + s.reserved[sandboxID]
}

// CloseSandbox immediately terminates all active and grace-period PTY sessions for sandboxID.
func (s *Service) CloseSandbox(sandboxID string) {
	s.mu.Lock()
	byID := s.sessions[sandboxID]
	if len(byID) == 0 {
		s.mu.Unlock()
		return
	}
	list := make([]*Session, 0, len(byID))
	for _, sess := range byID {
		list = append(list, sess)
	}
	delete(s.sessions, sandboxID)
	s.mu.Unlock()

	for _, sess := range list {
		sess.Close()
	}
}

// Close shuts down the PTY Service and terminates all tracked terminal sessions cleanly.
func (s *Service) Close(_ context.Context) error {
	s.mu.Lock()
	s.closed = true
	var list []*Session
	for sbID, byID := range s.sessions {
		for _, sess := range byID {
			list = append(list, sess)
		}
		delete(s.sessions, sbID)
	}
	s.mu.Unlock()

	for _, sess := range list {
		sess.Close()
	}
	for _, sess := range list {
		<-sess.doneCh
	}
	return nil
}

func (s *Service) removeSession(sandboxID, sessionID string) {
	s.mu.Lock()
	if byID := s.sessions[sandboxID]; byID != nil {
		delete(byID, sessionID)
		if len(byID) == 0 {
			delete(s.sessions, sandboxID)
		}
	}
	s.mu.Unlock()
}

func (s *Service) touchActivity(sandboxID string, force bool, sess ...*Session) {
	now := time.Now().UTC()
	if !force && len(sess) == 1 && sess[0] != nil {
		sess[0].actMu.Lock()
		if !sess[0].lastAct.IsZero() && now.Sub(sess[0].lastAct) < s.actDebounce {
			sess[0].actMu.Unlock()
			return
		}
		sess[0].lastAct = now
		sess[0].actMu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = s.sandboxes.TouchActivity(ctx, sandboxID, now)
}

func newSessionID() (string, error) {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "pty_" + hex.EncodeToString(raw[:]), nil
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

type attachment struct {
	id      uint64
	outCh   chan ServerMessage
	kickCh  chan struct{}
	kickEnd sync.Once
}

func (a *attachment) kick() {
	if a == nil {
		return
	}
	a.kickEnd.Do(func() {
		close(a.kickCh)
	})
}

// Session represents a live or grace-detached interactive PTY terminal process.
type Session struct {
	id          string
	sandboxID   string
	ownerID     string
	who         string
	argv0       string
	argc        int
	argvSHA     string
	sandboxUser string
	startedAt   time.Time
	svc         *Service
	pty         runtime.PTYSession
	grace       time.Duration
	cols        uint16
	rows        uint16

	ctx    context.Context
	cancel context.CancelFunc
	doneCh chan struct{}

	ring     *ringBuffer
	inBytes  *tokenBucket
	inMsgs   *tokenBucket
	outBytes *tokenBucket

	actMu   sync.Mutex
	lastAct time.Time

	mu         sync.Mutex
	nextAttID  uint64
	attached   *attachment
	graceTimer *time.Timer
	exited     bool
	exitCode   *int
	closed     bool

	closeOnce sync.Once
}

// ID returns the stable terminal session ID (usable for reconnect during session_grace_s).
func (s *Session) ID() string {
	return s.id
}

func (s *Session) isClosedOrExited() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed || s.exited
}

func (s *Session) attach(outCh chan ServerMessage) (att *attachment, replay []byte, cols, rows uint16, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.exited {
		return nil, nil, 0, 0, ErrSessionNotFound
	}
	if s.graceTimer != nil {
		s.graceTimer.Stop()
		s.graceTimer = nil
	}
	if s.attached != nil {
		s.attached.kick()
	}
	s.nextAttID++
	att = &attachment{
		id:     s.nextAttID,
		outCh:  outCh,
		kickCh: make(chan struct{}),
	}
	s.attached = att
	replay = s.ring.Bytes()
	return att, replay, s.cols, s.rows, nil
}

func (s *Session) detach(attID uint64) {
	var closeImmediately bool
	s.mu.Lock()
	if s.attached == nil || s.attached.id != attID {
		s.mu.Unlock()
		return
	}
	s.attached = nil
	if !s.exited && !s.closed {
		if s.grace <= 0 {
			closeImmediately = true
		} else {
			if s.graceTimer != nil {
				s.graceTimer.Stop()
			}
			s.graceTimer = time.AfterFunc(s.grace, s.onGraceExpired)
		}
	}
	s.mu.Unlock()

	if closeImmediately {
		go s.Close()
	}
}

func (s *Session) onGraceExpired() {
	s.mu.Lock()
	stillDetached := s.attached == nil && !s.closed && !s.exited
	s.graceTimer = nil
	s.mu.Unlock()
	if stillDetached {
		s.Close()
	}
}

func (s *Session) writeInput(ctx context.Context, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	waitCtx, cancel := context.WithTimeout(ctx, s.svc.inputWaitCap)
	defer cancel()
	if err := s.inMsgs.Wait(waitCtx, 1); err != nil {
		return err
	}
	if err := s.inBytes.Wait(waitCtx, float64(len(data))); err != nil {
		return err
	}
	master := s.pty.Master()
	if master == nil {
		return io.ErrClosedPipe
	}
	if _, err := master.Write(data); err != nil {
		return err
	}
	s.svc.touchActivity(s.sandboxID, false, s)
	return nil
}

func (s *Session) checkControlRate(ctx context.Context) error {
	waitCtx, cancel := context.WithTimeout(ctx, s.svc.inputWaitCap)
	defer cancel()
	return s.inMsgs.Wait(waitCtx, 1)
}

func (s *Session) resize(cols, rows uint16) error {
	if cols == 0 || rows == 0 || cols > MaxCols || rows > MaxRows {
		return fmt.Errorf("%w: cols (1..%d) and rows (1..%d) out of bounds", ErrInvalidRequest, MaxCols, MaxRows)
	}
	if err := s.pty.Resize(cols, rows); err != nil {
		return err
	}
	s.mu.Lock()
	s.cols = cols
	s.rows = rows
	s.mu.Unlock()
	s.svc.touchActivity(s.sandboxID, true)
	return nil
}

func (s *Session) sendSignal(name string) error {
	sig, ok := allowedSignals[strings.ToUpper(strings.TrimSpace(name))]
	if !ok {
		return fmt.Errorf("%w: unsupported signal %q", ErrInvalidRequest, name)
	}
	if err := s.pty.Signal(sig); err != nil {
		return err
	}
	s.svc.touchActivity(s.sandboxID, true)
	return nil
}

func (s *Session) readLoop() {
	defer close(s.doneCh)
	defer s.svc.removeSession(s.sandboxID, s.id)

	master := s.pty.Master()
	buf := make([]byte, 16*1024)
	for {
		n, err := master.Read(buf)
		if n > 0 {
			if wErr := s.outBytes.Wait(s.ctx, float64(n)); wErr != nil {
				break
			}
			cp := make([]byte, n)
			copy(cp, buf[:n])
			s.ring.Write(cp)
			s.svc.touchActivity(s.sandboxID, false, s)

			s.mu.Lock()
			att := s.attached
			s.mu.Unlock()
			if att != nil {
				msg := ServerMessage{
					Type: "data",
					Data: cp,
					TS:   time.Now().UTC(),
				}
				select {
				case att.outCh <- msg:
				case <-att.kickCh:
				case <-s.ctx.Done():
				case <-time.After(2 * time.Second):
					// Drop stalled client attachment rather than blocking the PTY reader/ring.
					att.kick()
				}
			}
		}
		if err != nil {
			break
		}
	}

	res, wErr := s.pty.Wait()
	code := res.ExitCode
	now := time.Now().UTC()
	s.svc.touchActivity(s.sandboxID, true)
	if s.svc.audit != nil && !s.startedAt.IsZero() {
		durMS := now.Sub(s.startedAt).Milliseconds()
		if durMS < 0 {
			durMS = 0
		}
		auditCode := code
		if wErr != nil && auditCode == 0 {
			auditCode = -1
		}
		aCtx, aCancel := context.WithTimeout(context.WithoutCancel(s.ctx), 2*time.Second)
		if aErr := s.svc.audit.RecordExecAudit(aCtx, logs.AuditEntry{
			Kind:        "terminal",
			SandboxID:   s.sandboxID,
			OwnerID:     s.ownerID,
			Who:         s.who,
			Argv0:       s.argv0,
			Argc:        s.argc,
			ArgvSHA256:  s.argvSHA,
			SandboxUser: s.sandboxUser,
			DurationMS:  durMS,
			ExitCode:    auditCode,
			CreatedAt:   now,
		}); aErr != nil {
			s.svc.logger.Warn("record terminal audit failed", slog.String("sandbox_id", s.sandboxID), slog.String("error", aErr.Error()))
		}
		aCancel()
	}

	s.mu.Lock()
	if s.graceTimer != nil {
		s.graceTimer.Stop()
		s.graceTimer = nil
	}
	s.exited = true
	s.exitCode = &code
	att := s.attached
	s.mu.Unlock()

	if att != nil {
		var endMsg ServerMessage
		if wErr != nil && !errors.Is(s.ctx.Err(), context.Canceled) {
			endMsg = ServerMessage{
				Type:    "error",
				Code:    "pty_failed",
				Message: wErr.Error(),
				TS:      now,
			}
		} else {
			endMsg = ServerMessage{
				Type:     "exit",
				ExitCode: &code,
				TS:       now,
			}
		}
		select {
		case att.outCh <- endMsg:
		case <-att.kickCh:
		case <-time.After(500 * time.Millisecond):
		}
	}

	s.closeInternal(false)
}

// Close cancels the grace timer, closes the PTY process tree and master FD, and removes session tracking.
func (s *Session) Close() {
	s.closeInternal(true)
}

func (s *Session) closeInternal(kickAttached bool) {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		if s.graceTimer != nil {
			s.graceTimer.Stop()
			s.graceTimer = nil
		}
		att := s.attached
		if kickAttached {
			s.attached = nil
		}
		s.mu.Unlock()

		if kickAttached && att != nil {
			att.kick()
		}
		s.cancel()
		_ = s.pty.Close()
		s.svc.removeSession(s.sandboxID, s.id)
	})
}
