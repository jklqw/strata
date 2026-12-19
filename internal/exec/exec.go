package exec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/logs"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
)

const (
	// DefaultTimeout is applied when POST /v1/sandboxes/{id}/exec omits timeout_s.
	DefaultTimeout = 30 * time.Second
	// MaxTimeout bounds the longest allowed exec invocation.
	MaxTimeout = 600 * time.Second
	// DefaultMaxOutputBytes caps combined stdout+stderr forwarded per exec stream.
	DefaultMaxOutputBytes int64 = 4 << 20
	// MaxCmdArgs caps argument count for a single exec call.
	MaxCmdArgs = 256
)

var (
	// ErrInvalidRequest indicates invalid exec parameters (empty cmd, tty=true, invalid user/cwd/env/timeout).
	ErrInvalidRequest = errors.New("invalid exec request")
)

// SandboxStore abstracts sandbox lookup and activity updates for exec handlers.
type SandboxStore interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	TouchActivity(ctx context.Context, id string, at time.Time) error
}

// Runner abstracts runtime command execution inside a running sandbox.
type Runner interface {
	Exec(ctx context.Context, sandboxID string, opts runtime.ExecOptions) (runtime.ExecResult, error)
}

// AuditRecorder persists sanitized execution metadata without secrets or raw command args.
type AuditRecorder interface {
	RecordExecAudit(ctx context.Context, entry logs.AuditEntry) error
}

// Options configures the non-interactive streamed exec Service.
type Options struct {
	Sandboxes      SandboxStore
	Runner         Runner
	Audit          AuditRecorder
	MaxOutputBytes int64
	DefaultTimeout time.Duration
	MaxTimeout     time.Duration
	Logger         *slog.Logger
}

// Request models the JSON payload for POST /v1/sandboxes/{id}/exec (§9.7).
type Request struct {
	Cmd      []string          `json:"cmd"`
	Env      map[string]string `json:"env,omitempty"`
	Cwd      string            `json:"cwd,omitempty"`
	User     string            `json:"user,omitempty"`
	TimeoutS int               `json:"timeout_s,omitempty"`
	TTY      bool              `json:"tty,omitempty"`
}

// Event models one streamed NDJSON / SSE frame returned by POST /v1/sandboxes/{id}/exec.
type Event struct {
	Type       string    `json:"type"`
	Data       []byte    `json:"data,omitempty"`
	Stream     string    `json:"stream,omitempty"`
	LimitBytes int64     `json:"limit_bytes,omitempty"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	TimedOut   bool      `json:"timed_out,omitempty"`
	Code       string    `json:"code,omitempty"`
	Message    string    `json:"message,omitempty"`
	TS         time.Time `json:"ts"`
}

// Service validates, streams, output-caps, and tracks activity for non-interactive exec calls.
type Service struct {
	sandboxes      SandboxStore
	runner         Runner
	audit          AuditRecorder
	maxOutputBytes int64
	defaultTimeout time.Duration
	maxTimeout     time.Duration
	logger         *slog.Logger
	autoThaw       func(ctx context.Context, sandboxID string) error
}

// SetAutoThaw registers an optional callback that thaws a paused sandbox before exec (S074).
func (s *Service) SetAutoThaw(fn func(ctx context.Context, sandboxID string) error) {
	s.autoThaw = fn
}

// NewService constructs a validated streamed exec Service.
func NewService(opts Options) (*Service, error) {
	if opts.Sandboxes == nil {
		return nil, errors.New("exec service requires non-nil SandboxStore")
	}
	if opts.Runner == nil {
		return nil, errors.New("exec service requires non-nil Runner")
	}
	maxOut := opts.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = DefaultMaxOutputBytes
	}
	defT := opts.DefaultTimeout
	if defT <= 0 {
		defT = DefaultTimeout
	}
	maxT := opts.MaxTimeout
	if maxT <= 0 {
		maxT = MaxTimeout
	}
	if defT > maxT {
		defT = maxT
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		sandboxes:      opts.Sandboxes,
		runner:         opts.Runner,
		audit:          opts.Audit,
		maxOutputBytes: maxOut,
		defaultTimeout: defT,
		maxTimeout:     maxT,
		logger:         logger,
	}, nil
}

// Prepared holds validated execution parameters bound to an active sandbox.
type Prepared struct {
	Sandbox *sandbox.Sandbox
	Args    []string
	Env     []string
	Cwd     string
	User    string
	Timeout time.Duration
	Who     string
}

// Prepare validates req against sb state and §9.7 / §13 constraints prior to opening an HTTP response stream.
func (s *Service) Prepare(ctx context.Context, sandboxID string, req Request) (*Prepared, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	if req.TTY {
		return nil, fmt.Errorf("%w: tty=true is not supported on /exec; use WebSocket /terminal", ErrInvalidRequest)
	}
	if len(req.Cmd) == 0 || len(req.Cmd) > MaxCmdArgs {
		return nil, fmt.Errorf("%w: cmd must contain between 1 and %d arguments", ErrInvalidRequest, MaxCmdArgs)
	}
	if strings.TrimSpace(req.Cmd[0]) == "" {
		return nil, fmt.Errorf("%w: cmd[0] must not be empty", ErrInvalidRequest)
	}
	args := make([]string, len(req.Cmd))
	for i, a := range req.Cmd {
		if strings.ContainsRune(a, '\x00') {
			return nil, fmt.Errorf("%w: cmd[%d] contains NUL byte", ErrInvalidRequest, i)
		}
		args[i] = a
	}

	cwd := strings.TrimSpace(req.Cwd)
	if cwd != "" {
		if len(cwd) > 4096 || strings.ContainsAny(cwd, "\x00\r\n") || !strings.HasPrefix(cwd, "/") {
			return nil, fmt.Errorf("%w: cwd must be an absolute path inside the sandbox without control characters", ErrInvalidRequest)
		}
		cwd = path.Clean(cwd)
	}

	if req.Env != nil {
		if err := sandbox.ValidateEnv(req.Env); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
	}
	envSlice := make([]string, 0, len(req.Env))
	if len(req.Env) > 0 {
		keys := make([]string, 0, len(req.Env))
		for k := range req.Env {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			envSlice = append(envSlice, k+"="+req.Env[k])
		}
	}

	timeout := s.defaultTimeout
	if req.TimeoutS < 0 {
		return nil, fmt.Errorf("%w: timeout_s must be non-negative", ErrInvalidRequest)
	}
	if req.TimeoutS > 0 {
		timeout = time.Duration(req.TimeoutS) * time.Second
		if timeout > s.maxTimeout {
			return nil, fmt.Errorf("%w: timeout_s (%d) exceeds max (%d)", ErrInvalidRequest, req.TimeoutS, int(s.maxTimeout.Seconds()))
		}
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

	resolvedUser, err := resolveExecUser(req.User, sb)
	if err != nil {
		return nil, err
	}

	return &Prepared{
		Sandbox: sb,
		Args:    args,
		Env:     envSlice,
		Cwd:     cwd,
		User:    resolvedUser,
		Timeout: timeout,
		Who:     logs.CallerWho(ctx),
	}, nil
}

// Run executes p inside the sandbox and streams stdout/stderr/truncated/exit/error events into sink.
func (s *Service) Run(ctx context.Context, p *Prepared, sink *StreamSink) {
	if p == nil || p.Sandbox == nil {
		return
	}
	started := time.Now().UTC()
	_ = s.sandboxes.TouchActivity(context.WithoutCancel(ctx), p.Sandbox.ID, started)

	runCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()

	stdoutW := &chunkWriter{stream: "stdout", sink: sink}
	stderrW := &chunkWriter{stream: "stderr", sink: sink}

	res, err := s.runner.Exec(runCtx, p.Sandbox.ID, runtime.ExecOptions{
		ContainerID: p.Sandbox.ID,
		Args:        p.Args,
		Env:         p.Env,
		Cwd:         p.Cwd,
		User:        p.User,
		Stdout:      stdoutW,
		Stderr:      stderrW,
	})

	finished := time.Now().UTC()
	_ = s.sandboxes.TouchActivity(context.WithoutCancel(ctx), p.Sandbox.ID, finished)
	durMS := finished.Sub(started).Milliseconds()
	if durMS < 0 {
		durMS = 0
	}

	if err == nil {
		code := res.ExitCode
		s.recordAudit(ctx, p, durMS, code, false, finished)
		_ = sink.EmitControl(Event{
			Type:       "exit",
			ExitCode:   &code,
			DurationMS: durMS,
			TS:         finished,
		})
		return
	}

	if errors.Is(err, runtime.ErrTimeout) || errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		code := 124
		s.recordAudit(ctx, p, durMS, code, true, finished)
		_ = sink.EmitControl(Event{
			Type:    "error",
			Code:    "exec_timeout",
			Message: "command timed out",
			TS:      finished,
		})
		_ = sink.EmitControl(Event{
			Type:       "exit",
			ExitCode:   &code,
			DurationMS: durMS,
			TimedOut:   true,
			TS:         finished,
		})
		return
	}

	s.recordAudit(ctx, p, durMS, -1, false, finished)

	if errors.Is(ctx.Err(), context.Canceled) {
		return
	}

	errCode := "exec_failed"
	if errors.Is(err, sandbox.ErrConflict) || errors.Is(err, runtime.ErrNotFound) {
		errCode = "sandbox_conflict"
	}
	_ = sink.EmitControl(Event{
		Type:    "error",
		Code:    errCode,
		Message: err.Error(),
		TS:      finished,
	})
}

func (s *Service) recordAudit(ctx context.Context, p *Prepared, durMS int64, exitCode int, timedOut bool, at time.Time) {
	if s.audit == nil || p == nil || p.Sandbox == nil {
		return
	}
	who := p.Who
	if who == "" {
		who = logs.CallerWho(ctx)
	}
	argv0, argc, sha := logs.HashArgv(p.Args)
	aCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if err := s.audit.RecordExecAudit(aCtx, logs.AuditEntry{
		Kind:        "exec",
		SandboxID:   p.Sandbox.ID,
		OwnerID:     p.Sandbox.OwnerID,
		Who:         who,
		Argv0:       argv0,
		Argc:        argc,
		ArgvSHA256:  sha,
		SandboxUser: p.User,
		DurationMS:  durMS,
		ExitCode:    exitCode,
		TimedOut:    timedOut,
		CreatedAt:   at,
	}); err != nil {
		s.logger.Warn("record exec audit failed", slog.String("sandbox_id", p.Sandbox.ID), slog.String("error", err.Error()))
	}
}

func resolveExecUser(raw string, sb *sandbox.Sandbox) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" || u == sb.Username {
		return strconv.FormatUint(uint64(sb.UID), 10) + ":" + strconv.FormatUint(uint64(sb.UID), 10), nil
	}
	if u == "root" {
		return "0:0", nil
	}
	// Accept numeric uid or uid:gid within container bounds [0..65534].
	uidStr, gidStr, hasColon := strings.Cut(u, ":")
	uid, err := strconv.ParseUint(uidStr, 10, 32)
	if err != nil || uid > 65534 {
		return "", fmt.Errorf("%w: invalid exec user %q", ErrInvalidRequest, raw)
	}
	if !hasColon {
		return strconv.FormatUint(uid, 10) + ":" + strconv.FormatUint(uid, 10), nil
	}
	gid, err := strconv.ParseUint(gidStr, 10, 32)
	if err != nil || gid > 65534 {
		return "", fmt.Errorf("%w: invalid exec group %q", ErrInvalidRequest, raw)
	}
	return strconv.FormatUint(uid, 10) + ":" + strconv.FormatUint(gid, 10), nil
}

// StreamSink serializes NDJSON or SSE frames to an HTTP response with output size capping.
type StreamSink struct {
	mu             sync.Mutex
	w              io.Writer
	flusher        http.Flusher
	sse            bool
	maxOutputBytes int64
	writtenBytes   int64
	truncatedSent  bool
	closed         bool
}

// NewStreamSink wraps an HTTP ResponseWriter for thread-safe chunked NDJSON or SSE streaming.
func NewStreamSink(w io.Writer, sse bool, maxOutputBytes int64) *StreamSink {
	fl, _ := w.(http.Flusher)
	if maxOutputBytes <= 0 {
		maxOutputBytes = DefaultMaxOutputBytes
	}
	return &StreamSink{
		w:              w,
		flusher:        fl,
		sse:            sse,
		maxOutputBytes: maxOutputBytes,
	}
}

// EmitOutput writes stdout/stderr bytes respecting maxOutputBytes and emitting truncated at most once.
func (s *StreamSink) EmitOutput(stream string, p []byte) error {
	if len(p) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return io.ErrClosedPipe
	}

	remaining := s.maxOutputBytes - s.writtenBytes
	if remaining <= 0 {
		if !s.truncatedSent {
			s.truncatedSent = true
			_ = s.writeLocked(Event{
				Type:       "truncated",
				Stream:     stream,
				LimitBytes: s.maxOutputBytes,
				TS:         time.Now().UTC(),
			})
		}
		return nil
	}

	chunk := p
	hitCap := int64(len(chunk)) > remaining
	if hitCap {
		chunk = chunk[:remaining]
	}
	s.writtenBytes += int64(len(chunk))

	cp := make([]byte, len(chunk))
	copy(cp, chunk)
	if err := s.writeLocked(Event{
		Type: stream,
		Data: cp,
		TS:   time.Now().UTC(),
	}); err != nil {
		return err
	}

	if hitCap && !s.truncatedSent {
		s.truncatedSent = true
		return s.writeLocked(Event{
			Type:       "truncated",
			Stream:     stream,
			LimitBytes: s.maxOutputBytes,
			TS:         time.Now().UTC(),
		})
	}
	return nil
}

// EmitControl writes terminal control frames (exit, error) regardless of output byte cap.
func (s *StreamSink) EmitControl(ev Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return io.ErrClosedPipe
	}
	return s.writeLocked(ev)
}

func (s *StreamSink) writeLocked(ev Event) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	var line []byte
	if s.sse {
		line = fmt.Appendf(nil, "event: %s\ndata: %s\n\n", ev.Type, payload)
	} else {
		payload = append(payload, '\n')
		line = payload
	}
	if _, err := s.w.Write(line); err != nil {
		s.closed = true
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	return nil
}

type chunkWriter struct {
	stream string
	sink   *StreamSink
}

func (c *chunkWriter) Write(p []byte) (int, error) {
	if err := c.sink.EmitOutput(c.stream, p); err != nil {
		return 0, err
	}
	return len(p), nil
}
