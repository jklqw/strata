package exec

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/logs"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
)

type stubAuditRecorder struct {
	mu      sync.Mutex
	entries []logs.AuditEntry
}

func (a *stubAuditRecorder) RecordExecAudit(_ context.Context, entry logs.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = append(a.entries, entry)
	return nil
}

type stubStore struct {
	mu      sync.Mutex
	boxes   map[string]*sandbox.Sandbox
	touches []time.Time
}

func (s *stubStore) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sb, ok := s.boxes[id]
	if !ok {
		return nil, sandbox.ErrNotFound
	}
	cp := *sb
	return &cp, nil
}

func (s *stubStore) TouchActivity(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sb, ok := s.boxes[id]
	if !ok {
		return sandbox.ErrNotFound
	}
	t := at
	sb.LastActivityAt = &t
	s.touches = append(s.touches, t)
	return nil
}

type stubRunner struct {
	fn func(ctx context.Context, id string, opts runtime.ExecOptions) (runtime.ExecResult, error)
}

func (r *stubRunner) Exec(ctx context.Context, id string, opts runtime.ExecOptions) (runtime.ExecResult, error) {
	return r.fn(ctx, id, opts)
}

func TestPrepareValidationNegatives(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	st := &stubStore{
		boxes: map[string]*sandbox.Sandbox{
			"sbx_1": {ID: "sbx_1", Username: "alice", UID: 10000, State: sandbox.StateRunning},
			"sbx_2": {ID: "sbx_2", Username: "bob", UID: 10001, State: sandbox.StateStopped},
			"sbx_3": {ID: "sbx_3", Username: "carol", UID: 10002, State: sandbox.StateCold},
		},
	}
	svc, err := NewService(Options{
		Sandboxes:      st,
		Runner:         &stubRunner{},
		MaxOutputBytes: 1024,
		DefaultTimeout: 10 * time.Second,
		MaxTimeout:     60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	badReqs := []struct {
		name string
		id   string
		req  Request
		want error
	}{
		{"invalid id", "../etc", Request{Cmd: []string{"/bin/true"}}, sandbox.ErrInvalidSpec},
		{"missing sandbox", "sbx_missing", Request{Cmd: []string{"/bin/true"}}, sandbox.ErrNotFound},
		{"stopped sandbox", "sbx_2", Request{Cmd: []string{"/bin/true"}}, sandbox.ErrConflict},
		{"cold sandbox", "sbx_3", Request{Cmd: []string{"/bin/true"}}, sandbox.ErrConflict},
		{"empty cmd", "sbx_1", Request{}, ErrInvalidRequest},
		{"blank cmd[0]", "sbx_1", Request{Cmd: []string{"  "}}, ErrInvalidRequest},
		{"nul byte in arg", "sbx_1", Request{Cmd: []string{"/bin/echo", "a\x00b"}}, ErrInvalidRequest},
		{"tty true rejected", "sbx_1", Request{Cmd: []string{"/bin/sh"}, TTY: true}, ErrInvalidRequest},
		{"relative cwd rejected", "sbx_1", Request{Cmd: []string{"/bin/pwd"}, Cwd: "rel/path"}, ErrInvalidRequest},
		{"newline cwd rejected", "sbx_1", Request{Cmd: []string{"/bin/pwd"}, Cwd: "/tmp\nbad"}, ErrInvalidRequest},
		{"invalid env key", "sbx_1", Request{Cmd: []string{"/bin/env"}, Env: map[string]string{"BAD-KEY": "1"}}, ErrInvalidRequest},
		{"unknown username", "sbx_1", Request{Cmd: []string{"/bin/id"}, User: "mallory"}, ErrInvalidRequest},
		{"negative uid", "sbx_1", Request{Cmd: []string{"/bin/id"}, User: "-1"}, ErrInvalidRequest},
		{"too high uid", "sbx_1", Request{Cmd: []string{"/bin/id"}, User: "70000"}, ErrInvalidRequest},
		{"negative timeout", "sbx_1", Request{Cmd: []string{"/bin/true"}, TimeoutS: -5}, ErrInvalidRequest},
		{"timeout over max", "sbx_1", Request{Cmd: []string{"/bin/true"}, TimeoutS: 120}, ErrInvalidRequest},
	}

	for _, tc := range badReqs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := svc.Prepare(ctx, tc.id, tc.req); !errors.Is(err, tc.want) {
				t.Fatalf("Prepare(%s) err = %v, want errors.Is(%v)", tc.name, err, tc.want)
			}
		})
	}
}

func TestHandlerNDJSONSSECapTimeoutAndRouteCoexistence(t *testing.T) {
	t.Parallel()

	st := &stubStore{
		boxes: map[string]*sandbox.Sandbox{
			"sbx_run":  {ID: "sbx_run", Username: "alice", UID: 10000, State: sandbox.StateRunning},
			"sbx_stop": {ID: "sbx_stop", Username: "bob", UID: 10001, State: sandbox.StateStopped},
		},
	}

	var lastOpts runtime.ExecOptions
	runner := &stubRunner{
		fn: func(ctx context.Context, _ string, opts runtime.ExecOptions) (runtime.ExecResult, error) {
			lastOpts = opts
			switch opts.Args[0] {
			case "/bin/say":
				_, _ = io.WriteString(opts.Stdout, "hello stdout\n")
				_, _ = io.WriteString(opts.Stderr, "hello stderr\n")
				return runtime.ExecResult{ExitCode: 7}, nil
			case "/bin/flood":
				_, _ = opts.Stdout.Write(bytes.Repeat([]byte("A"), 200))
				_, _ = opts.Stderr.Write(bytes.Repeat([]byte("B"), 50))
				return runtime.ExecResult{ExitCode: 0}, nil
			case "/bin/hang":
				<-ctx.Done()
				return runtime.ExecResult{}, runtime.ErrTimeout
			default:
				return runtime.ExecResult{ExitCode: 0}, nil
			}
		},
	}

	aud := &stubAuditRecorder{}
	svc, err := NewService(Options{
		Sandboxes:      st,
		Runner:         runner,
		Audit:          aud,
		MaxOutputBytes: 64,
		DefaultTimeout: 5 * time.Second,
		MaxTimeout:     30 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	// Coexist with POST /v1/sandboxes/ wildcard action route like cmd/stratad.
	mux.HandleFunc("POST /v1/sandboxes/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	})
	RegisterRoutes(mux, svc)

	srv := httptest.NewServer(mux)
	defer srv.Close()

	postReq := func(urlPath, body string) *http.Response {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, rErr := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+urlPath, rdr)
		if rErr != nil {
			t.Fatal(rErr)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		r, dErr := srv.Client().Do(req)
		if dErr != nil {
			t.Fatal(dErr)
		}
		return r
	}

	// 1. NDJSON stream stdout + stderr + exit_code=7 + TouchActivity + default UID user resolution.
	resp := postReq("/v1/sandboxes/sbx_run/exec", `{"cmd":["/bin/say"],"env":{"B":"2","A":"1"},"cwd":"/workspace/../work"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("unexpected status=%d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var evs []Event
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		var ev Event
		if uErr := json.Unmarshal(sc.Bytes(), &ev); uErr != nil {
			t.Fatalf("decode ndjson: %v", uErr)
		}
		evs = append(evs, ev)
	}
	_ = resp.Body.Close()

	if lastOpts.User != "10000:10000" || lastOpts.Cwd != "/work" || !slices.Equal(lastOpts.Env, []string{"A=1", "B=2"}) {
		t.Fatalf("unexpected resolved ExecOptions: %+v", lastOpts)
	}
	var gotOut, gotErr string
	exitCode := -1
	for _, ev := range evs {
		switch ev.Type {
		case "stdout":
			gotOut += string(ev.Data)
		case "stderr":
			gotErr += string(ev.Data)
		case "exit":
			if ev.ExitCode != nil {
				exitCode = *ev.ExitCode
			}
		}
	}
	if gotOut != "hello stdout\n" || gotErr != "hello stderr\n" || exitCode != 7 {
		t.Fatalf("unexpected stream data out=%q err=%q code=%d", gotOut, gotErr, exitCode)
	}
	if st.boxes["sbx_run"].LastActivityAt == nil {
		t.Fatal("expected LastActivityAt updated")
	}

	// 2. Output cap truncation sends truncated once and still sends exit frame.
	resp2 := postReq("/v1/sandboxes/sbx_run/exec?format=sse", `{"cmd":["/bin/flood"],"user":"root"}`)
	if !strings.Contains(resp2.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected SSE content-type, got %q", resp2.Header.Get("Content-Type"))
	}
	rawSSE, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if lastOpts.User != "0:0" {
		t.Fatalf("expected user root -> 0:0, got %q", lastOpts.User)
	}
	if strings.Count(string(rawSSE), "event: truncated") != 1 || !strings.Contains(string(rawSSE), "event: exit") {
		t.Fatalf("expected single truncated + exit in SSE stream:\n%s", string(rawSSE))
	}

	// 3. Timeout emits error(exec_timeout) and exit(124, timed_out=true).
	resp3 := postReq("/v1/sandboxes/sbx_run/exec", `{"cmd":["/bin/hang"],"timeout_s":1}`)
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if !strings.Contains(string(body3), `"code":"exec_timeout"`) || !strings.Contains(string(body3), `"timed_out":true`) {
		t.Fatalf("expected exec_timeout & timed_out=true, got:\n%s", string(body3))
	}

	// 4. Stopped sandbox returns 409 JSON error before opening stream.
	resp4 := postReq("/v1/sandboxes/sbx_stop/exec", `{"cmd":["/bin/true"]}`)
	_ = resp4.Body.Close()
	if resp4.StatusCode != http.StatusConflict {
		t.Fatalf("stopped sandbox status = %d, want 409", resp4.StatusCode)
	}

	// 5. Wildcard action route still dispatches :start cleanly.
	resp5 := postReq("/v1/sandboxes/sbx_run:start", "")
	_ = resp5.Body.Close()
	if resp5.StatusCode != http.StatusAccepted {
		t.Fatalf(":start route status = %d, want 202", resp5.StatusCode)
	}

	// 6. Audit records exec calls without leaking raw env/arg secrets.
	resp6 := postReq("/v1/sandboxes/sbx_run/exec", `{"cmd":["/bin/say","--password=RAW_SECRET_ARG"],"env":{"API_KEY":"RAW_ENV_SECRET"}}`)
	_, _ = io.Copy(io.Discard, resp6.Body)
	_ = resp6.Body.Close()

	aud.mu.Lock()
	defer aud.mu.Unlock()
	if len(aud.entries) != 4 {
		t.Fatalf("audit entries = %d, want 4", len(aud.entries))
	}
	if !aud.entries[2].TimedOut || aud.entries[2].ExitCode != 124 {
		t.Fatalf("expected timeout audit entry at idx 2, got %+v", aud.entries[2])
	}
	last := aud.entries[3]
	if last.Kind != "exec" || last.Argv0 != "/bin/say" || last.Argc != 2 || last.ExitCode != 7 {
		t.Fatalf("unexpected last audit entry: %+v", last)
	}
	rawAud, _ := json.Marshal(aud.entries)
	if strings.Contains(string(rawAud), "RAW_SECRET_ARG") || strings.Contains(string(rawAud), "RAW_ENV_SECRET") {
		t.Fatalf("audit entries leaked raw secrets: %s", rawAud)
	}
}
