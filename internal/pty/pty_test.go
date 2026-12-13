package pty_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jklqw/strata/internal/logs"
	"github.com/jklqw/strata/internal/pty"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/pkg/client"
)

type fakeAuditRecorder struct {
	mu      sync.Mutex
	entries []logs.AuditEntry
}

func (a *fakeAuditRecorder) RecordExecAudit(_ context.Context, entry logs.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, entry)
	return nil
}

type fakeSandboxStore struct {
	mu        sync.Mutex
	sandboxes map[string]*sandbox.Sandbox
	touches   map[string]int
}

func newFakeSandboxStore() *fakeSandboxStore {
	return &fakeSandboxStore{
		sandboxes: make(map[string]*sandbox.Sandbox),
		touches:   make(map[string]int),
	}
}

func (f *fakeSandboxStore) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sb, ok := f.sandboxes[id]
	if !ok {
		return nil, fmt.Errorf("%w: %s", sandbox.ErrNotFound, id)
	}
	cp := *sb
	return &cp, nil
}

func (f *fakeSandboxStore) TouchActivity(_ context.Context, id string, at time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if sb, ok := f.sandboxes[id]; ok {
		t := at
		sb.LastActivityAt = &t
		f.touches[id]++
	}
	return nil
}

// socketpairPTY uses syscall.Socketpair(AF_UNIX, SOCK_STREAM) so master is a real full-duplex *os.File.
type socketpairPTY struct {
	master *os.File
	slave  *os.File

	mu        sync.Mutex
	cols      uint16
	rows      uint16
	resizes   [][2]uint16
	signals   []syscall.Signal
	exitCode  int
	closed    bool
	doneCh    chan struct{}
	closeOnce sync.Once
}

func newSocketpairPTY(cols, rows uint16, echoLoop bool) (*socketpairPTY, error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, err
	}
	for _, fd := range fds {
		syscall.CloseOnExec(fd)
		if err := syscall.SetNonblock(fd, true); err != nil {
			_ = syscall.Close(fds[0])
			_ = syscall.Close(fds[1])
			return nil, err
		}
	}
	master := os.NewFile(uintptr(fds[0]), "fake-pty-master")
	slave := os.NewFile(uintptr(fds[1]), "fake-pty-slave")
	p := &socketpairPTY{
		master: master,
		slave:  slave,
		cols:   cols,
		rows:   rows,
		doneCh: make(chan struct{}),
	}
	if echoLoop {
		go func() {
			defer p.exit(0)
			buf := make([]byte, 4096)
			for {
				n, rErr := slave.Read(buf)
				if n > 0 {
					chunk := append([]byte("ECHO:"), buf[:n]...)
					_, _ = slave.Write(chunk)
				}
				if rErr != nil {
					return
				}
			}
		}()
	}
	return p, nil
}

func (p *socketpairPTY) exit(code int) {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.exitCode = code
		p.closed = true
		p.mu.Unlock()
		_ = p.slave.Close()
		close(p.doneCh)
	})
}

func (p *socketpairPTY) Master() *os.File { return p.master }
func (p *socketpairPTY) PID() int         { return 4242 }
func (p *socketpairPTY) InitPID() int     { return 100 }

func (p *socketpairPTY) Signal(sig syscall.Signal) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return os.ErrClosed
	}
	p.signals = append(p.signals, sig)
	return nil
}

func (p *socketpairPTY) Resize(cols, rows uint16) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cols == 0 || rows == 0 {
		return errors.New("invalid size")
	}
	p.cols = cols
	p.rows = rows
	p.resizes = append(p.resizes, [2]uint16{cols, rows})
	return nil
}

func (p *socketpairPTY) Wait() (runtime.ExecResult, error) {
	<-p.doneCh
	p.mu.Lock()
	defer p.mu.Unlock()
	return runtime.ExecResult{ExitCode: p.exitCode}, nil
}

func (p *socketpairPTY) Close() error {
	p.exit(0)
	return p.master.Close()
}

type fakePTYRunner struct {
	mu       sync.Mutex
	created  []*socketpairPTY
	lastOpts runtime.PTYOptions
	echoLoop bool
	startErr error
}

func (r *fakePTYRunner) ExecPTY(_ context.Context, _ string, opts runtime.PTYOptions) (runtime.PTYSession, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastOpts = opts
	if r.startErr != nil {
		return nil, r.startErr
	}
	p, err := newSocketpairPTY(opts.Cols, opts.Rows, r.echoLoop)
	if err != nil {
		return nil, err
	}
	r.created = append(r.created, p)
	return p, nil
}

func TestParseConnectParamsNegatives(t *testing.T) {
	t.Parallel()

	store := newFakeSandboxStore()
	store.sandboxes["sbx_run"] = &sandbox.Sandbox{ID: "sbx_run", Username: "alice", UID: 10000, State: sandbox.StateRunning}
	store.sandboxes["sbx_stop"] = &sandbox.Sandbox{ID: "sbx_stop", Username: "alice", UID: 10000, State: sandbox.StateStopped}

	runner := &fakePTYRunner{echoLoop: true}
	svc, err := pty.NewService(pty.Options{Sandboxes: store, Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.Background()) })

	cases := []struct {
		name    string
		id      string
		query   url.Values
		wantErr error
	}{
		{"invalid sandbox id", "bad id", nil, sandbox.ErrInvalidSpec},
		{"missing sandbox", "sbx_missing", nil, sandbox.ErrNotFound},
		{"stopped sandbox", "sbx_stop", nil, sandbox.ErrConflict},
		{"bad session_id", "sbx_run", url.Values{"session_id": {"../etc"}}, pty.ErrInvalidRequest},
		{"zero cols", "sbx_run", url.Values{"cols": {"0"}}, pty.ErrInvalidRequest},
		{"too large cols", "sbx_run", url.Values{"cols": {"1001"}}, pty.ErrInvalidRequest},
		{"too large rows", "sbx_run", url.Values{"rows": {"501"}}, pty.ErrInvalidRequest},
		{"negative grace", "sbx_run", url.Values{"session_grace_s": {"-1"}}, pty.ErrInvalidRequest},
		{"grace over max", "sbx_run", url.Values{"session_grace_s": {"9999"}}, pty.ErrInvalidRequest},
		{"relative cwd", "sbx_run", url.Values{"cwd": {"home/alice"}}, pty.ErrInvalidRequest},
		{"newline in cwd", "sbx_run", url.Values{"cwd": {"/tmp\n/bad"}}, pty.ErrInvalidRequest},
		{"bad term", "sbx_run", url.Values{"term": {"xterm;rm -rf /"}}, pty.ErrInvalidRequest},
		{"blank cmd", "sbx_run", url.Values{"cmd": {"  "}}, pty.ErrInvalidRequest},
		{"nul in cmd", "sbx_run", url.Values{"cmd": {"/bin/echo", "a\x00b"}}, pty.ErrInvalidRequest},
		{"unknown user", "sbx_run", url.Values{"user": {"nobody2"}}, pty.ErrInvalidRequest},
		{"uid over 65534", "sbx_run", url.Values{"user": {"70000"}}, pty.ErrInvalidRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := svc.ParseConnectParams(t.Context(), tc.id, tc.query); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseConnectParams(%s) = %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}

	p, err := svc.ParseConnectParams(t.Context(), "sbx_run", url.Values{
		"cols": {"120"},
		"rows": {"40"},
		"cwd":  {"/home/alice//work"},
	})
	if err != nil {
		t.Fatalf("valid ParseConnectParams failed: %v", err)
	}
	if p.User != "10000:10000" || p.Cwd != "/home/alice/work" || p.Cols != 120 || p.Rows != 40 || p.Args[0] != "/bin/bash" {
		t.Fatalf("unexpected resolved params: %+v", p)
	}

	rootP, err := svc.ParseConnectParams(t.Context(), "sbx_run", url.Values{"user": {"root"}})
	if err != nil || rootP.User != "0:0" {
		t.Fatalf("root user resolution = (%+v, %v), want 0:0", rootP, err)
	}

	if _, _, err := svc.AcquireSession(t.Context(), &pty.ConnectParams{
		SandboxID: "sbx_run",
		SessionID: "pty_0123456789abcdef",
	}); !errors.Is(err, pty.ErrSessionNotFound) {
		t.Fatalf("AcquireSession unknown session = %v, want ErrSessionNotFound", err)
	}
}

func TestWebSocketTerminalLifecycleSignalsResizeGraceAndLimits(t *testing.T) {
	t.Parallel()

	store := newFakeSandboxStore()
	store.sandboxes["sbx_term"] = &sandbox.Sandbox{ID: "sbx_term", Username: "alice", UID: 10000, State: sandbox.StateRunning}
	store.sandboxes["sbx_other"] = &sandbox.Sandbox{ID: "sbx_other", Username: "bob", UID: 10001, State: sandbox.StateRunning}

	aud := &fakeAuditRecorder{}
	runner := &fakePTYRunner{echoLoop: false}
	svc, err := pty.NewService(pty.Options{
		Sandboxes:             store,
		Runner:                runner,
		Audit:                 aud,
		MaxSessionsPerSandbox: 2,
		DefaultSessionGrace:   30 * time.Second,
		InputBytesPerSec:      1024 * 1024,
		InputMsgsPerSec:       1000,
		OutputBytesPerSec:     1024 * 1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.Background()) })

	mux := http.NewServeMux()
	pty.RegisterRoutes(mux, svc)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cli, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}

	grace := 5
	sess, err := cli.DialTerminal(t.Context(), "sbx_term", client.TerminalOptions{
		Cols:          100,
		Rows:          30,
		SessionGraceS: &grace,
	})
	if err != nil {
		t.Fatalf("DialTerminal: %v", err)
	}
	if sess.SessionID() == "" || sess.Cols() != 100 || sess.Rows() != 30 || sess.Reattached() {
		t.Fatalf("unexpected ready state: id=%s cols=%d rows=%d reattached=%v", sess.SessionID(), sess.Cols(), sess.Rows(), sess.Reattached())
	}

	ptyMock := runner.created[0]

	// Input -> slave, slave -> output.
	if err := sess.SendData(t.Context(), []byte("hello\n")); err != nil {
		t.Fatalf("SendData: %v", err)
	}
	gotSlave := make([]byte, 16)
	n, err := ptyMock.slave.Read(gotSlave)
	if err != nil || string(gotSlave[:n]) != "hello\n" {
		t.Fatalf("slave read = (%q, %v), want hello\\n", string(gotSlave[:n]), err)
	}

	if _, err := ptyMock.slave.Write([]byte("PROMPT> ")); err != nil {
		t.Fatal(err)
	}
	ev, err := sess.ReadEvent(t.Context())
	if err != nil || ev.Type != "data" || string(ev.Data) != "PROMPT> " {
		t.Fatalf("ReadEvent data = (%+v, %v)", ev, err)
	}

	// Ping/Pong.
	if err := sess.Ping(t.Context(), "p1"); err != nil {
		t.Fatal(err)
	}
	ev, err = sess.ReadEvent(t.Context())
	if err != nil || ev.Type != "pong" || ev.ID != "p1" {
		t.Fatalf("ReadEvent pong = (%+v, %v)", ev, err)
	}

	// Valid resize & negative out-of-bounds resize.
	if err := sess.Resize(t.Context(), 132, 43); err != nil {
		t.Fatal(err)
	}
	if err := sess.Resize(t.Context(), 9999, 10); err != nil {
		t.Fatal(err)
	}
	ev, err = sess.ReadEvent(t.Context())
	if err != nil || ev.Type != "error" || ev.Code != "invalid_resize" {
		t.Fatalf("expected invalid_resize error frame, got (%+v, %v)", ev, err)
	}

	// Valid signal & disallowed signal.
	if err := sess.SendSignal(t.Context(), "SIGINT"); err != nil {
		t.Fatal(err)
	}
	if err := sess.SendSignal(t.Context(), "SIGUSR1"); err != nil {
		t.Fatal(err)
	}
	ev, err = sess.ReadEvent(t.Context())
	if err != nil || ev.Type != "error" || ev.Code != "invalid_signal" {
		t.Fatalf("expected invalid_signal error frame, got (%+v, %v)", ev, err)
	}

	// Wait briefly for signal delivery before closing client WS.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ptyMock.mu.Lock()
		hasRes := len(ptyMock.resizes) > 0 && ptyMock.resizes[len(ptyMock.resizes)-1] == [2]uint16{132, 43}
		hasSig := len(ptyMock.signals) == 1 && ptyMock.signals[0] == syscall.SIGINT
		ptyMock.mu.Unlock()
		if hasRes && hasSig {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	ptyMock.mu.Lock()
	if len(ptyMock.resizes) == 0 || ptyMock.resizes[len(ptyMock.resizes)-1] != [2]uint16{132, 43} {
		t.Fatalf("expected resize [132,43], got %+v", ptyMock.resizes)
	}
	if len(ptyMock.signals) != 1 || ptyMock.signals[0] != syscall.SIGINT {
		t.Fatalf("expected [SIGINT], got %+v", ptyMock.signals)
	}
	ptyMock.mu.Unlock()

	// Disconnect client WS cleanly; PTY survives during session_grace_s and buffers output.
	sid := sess.SessionID()
	_ = sess.Close()
	if _, err := ptyMock.slave.Write([]byte("BUFFERED_WHILE_DETACHED\n")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	// Cross-sandbox hijack attempt with another sandbox ID must return 404.
	if _, err := cli.DialTerminal(t.Context(), "sbx_other", client.TerminalOptions{SessionID: sid}); err == nil {
		t.Fatal("expected 404 when attaching session via different sandbox ID")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 APIError for cross-sandbox attach, got %v", err)
		}
	}

	// Reconnect on the owning sandbox retrieves replay and keeps same session alive.
	reatt, err := cli.DialTerminal(t.Context(), "sbx_term", client.TerminalOptions{SessionID: sid})
	if err != nil {
		t.Fatalf("reattach DialTerminal: %v", err)
	}
	if !reatt.Reattached() || reatt.SessionID() != sid || reatt.Cols() != 132 || reatt.Rows() != 43 {
		t.Fatalf("unexpected reattach state: %+v", reatt)
	}
	ev, err = reatt.ReadEvent(t.Context())
	if err != nil || !ev.Replay || !strings.Contains(string(ev.Data), "BUFFERED_WHILE_DETACHED") {
		t.Fatalf("expected replay event with buffered output, got (%+v, %v)", ev, err)
	}

	// Open second concurrent session; third must hit 429 MaxSessionsPerSandbox=2.
	sess2, err := cli.DialTerminal(t.Context(), "sbx_term", client.TerminalOptions{SessionGraceS: &grace})
	if err != nil {
		t.Fatalf("second DialTerminal: %v", err)
	}
	defer func() { _ = sess2.Close() }()

	if _, err := cli.DialTerminal(t.Context(), "sbx_term", client.TerminalOptions{}); err == nil {
		t.Fatal("expected 429 when exceeding MaxSessionsPerSandbox")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected 429 APIError, got %v", err)
		}
	}

	// Process exit sends terminal exit frame and frees slot.
	ptyMock.exit(7)
	ev, err = reatt.ReadEvent(t.Context())
	if err != nil || ev.Type != "exit" || ev.ExitCode == nil || *ev.ExitCode != 7 {
		t.Fatalf("expected exit_code=7 event, got (%+v, %v)", ev, err)
	}
	_ = reatt.Close()

	// Closing remaining session via CloseSandbox clears ActiveCount to 0.
	svc.CloseSandbox("sbx_term")
	if got := svc.ActiveCount("sbx_term"); got != 0 {
		t.Fatalf("ActiveCount after CloseSandbox = %d, want 0", got)
	}

	audDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(audDeadline) {
		aud.mu.Lock()
		n := len(aud.entries)
		aud.mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	aud.mu.Lock()
	defer aud.mu.Unlock()
	if len(aud.entries) < 2 {
		t.Fatalf("expected 2 terminal audit entries, got %d (%+v)", len(aud.entries), aud.entries)
	}
	if aud.entries[0].Kind != "terminal" || aud.entries[0].ExitCode != 7 || aud.entries[0].SandboxID != "sbx_term" {
		t.Fatalf("unexpected first terminal audit entry: %+v", aud.entries[0])
	}
}

func TestSessionGraceExpiryAndRateLimits(t *testing.T) {
	t.Parallel()

	store := newFakeSandboxStore()
	store.sandboxes["sbx_grace"] = &sandbox.Sandbox{ID: "sbx_grace", Username: "alice", UID: 10000, State: sandbox.StateRunning}
	runner := &fakePTYRunner{echoLoop: true}

	svc, err := pty.NewService(pty.Options{
		Sandboxes:           store,
		Runner:              runner,
		DefaultSessionGrace: 1 * time.Second,
		InputBytesPerSec:    64,
		InputMsgsPerSec:     2,
		OutputBytesPerSec:   128,
		InputWaitCap:        20 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.Background()) })

	mux := http.NewServeMux()
	pty.RegisterRoutes(mux, svc)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cli, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}

	grace := 1
	sess, err := cli.DialTerminal(t.Context(), "sbx_grace", client.TerminalOptions{SessionGraceS: &grace})
	if err != nil {
		t.Fatal(err)
	}

	// Blast pings beyond InputMsgsPerSec=2 / burst=4 to trigger input_rate_limited.
	gotRateLimited := false
	for i := range 20 {
		if err := sess.Ping(t.Context(), fmt.Sprintf("p%d", i)); err != nil {
			break
		}
	}
	readCtx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	for {
		ev, rErr := sess.ReadEvent(readCtx)
		if rErr != nil {
			break
		}
		if ev.Type == "error" && ev.Code == "input_rate_limited" {
			gotRateLimited = true
			break
		}
	}
	if !gotRateLimited {
		t.Fatal("expected input_rate_limited error frame when bursting beyond InputMsgsPerSec")
	}

	sid := sess.SessionID()
	_ = sess.Close()

	// Wait > 1s grace window and verify session was reaped and reconnect returns 404.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if svc.ActiveCount("sbx_grace") == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if svc.ActiveCount("sbx_grace") != 0 {
		t.Fatalf("expected detached session to expire after grace=1s, active=%d", svc.ActiveCount("sbx_grace"))
	}
	if _, err := cli.DialTerminal(t.Context(), "sbx_grace", client.TerminalOptions{SessionID: sid}); err == nil {
		t.Fatal("expected 404 reattaching expired session")
	}
}

func TestBinaryFrameAndPreUpgradeAuthSocketSafety(t *testing.T) {
	t.Parallel()

	store := newFakeSandboxStore()
	store.sandboxes["sbx_bin"] = &sandbox.Sandbox{ID: "sbx_bin", Username: "alice", UID: 10000, State: sandbox.StateRunning}
	runner := &fakePTYRunner{echoLoop: true}

	svc, err := pty.NewService(pty.Options{Sandboxes: store, Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.Background()) })

	mux := http.NewServeMux()
	pty.RegisterRoutes(mux, svc)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Verify raw non-WS HTTP error works cleanly on stopped sandbox.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/v1/sandboxes/sbx_missing/terminal", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing sandbox status = %d, want 404", resp.StatusCode)
	}

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/v1/sandboxes/sbx_bin/terminal?session_grace_s=0"
	conn, wsResp, err := websocket.Dial(t.Context(), wsURL, nil)
	if wsResp != nil && wsResp.Body != nil {
		_ = wsResp.Body.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()

	// Consume ready frame.
	_, rawReady, err := conn.Read(t.Context())
	if err != nil || !strings.Contains(string(rawReady), `"ready"`) {
		t.Fatalf("expected ready frame, got (%q, %v)", string(rawReady), err)
	}

	if err := conn.Write(t.Context(), websocket.MessageBinary, []byte("BIN")); err != nil {
		t.Fatal(err)
	}
	_, rawEcho, err := conn.Read(t.Context())
	if err != nil {
		t.Fatalf("read binary echo frame: %v", err)
	}
	if !strings.Contains(string(rawEcho), "RUNITzpCSU4=") {
		t.Fatalf("expected ECHO:BIN base64 payload (RUNITzpCSU4=), got %s", string(rawEcho))
	}
}
