package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jklqw/strata/pkg/client"
)

func TestCLISandboxCommandsAgainstFakeServer(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	sb := client.Sandbox{
		ID:         "sbx_cli111111111",
		OwnerID:    "u_cli",
		Name:       "dev-box",
		Username:   "alice",
		UID:        10000,
		Image:      "ubuntu-24.04@1.0.1",
		Toolchains: []string{"go", "python-3.12"},
		State:      "stopped",
		IPAddr:     "10.88.0.12",
		Limits: client.SandboxLimits{
			MemoryMB:      1024,
			CPUMillis:     500,
			PIDs:          256,
			DiskMB:        2048,
			NetEgressKBps: 20000,
		},
		ProjIDSys:  100000,
		ProjIDHome: 100001,
		CreatedAt:  now,
		UpdatedAt:  now,
	}

	var lastAction string
	var lastPurge bool
	var lastExecCmd []string

	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		var req client.CreateSandboxRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.OwnerID != "u_cli" || req.Name != "dev-box" || req.Username != "alice" || len(req.Toolchains) != 2 || req.Env["FOO"] != "bar=1" {
			http.Error(w, "unexpected create payload", http.StatusBadRequest)
			return
		}
		if req.Hooks != nil && (req.Hooks.PreStart == "" || req.Hooks.SecretRef == "") {
			http.Error(w, "incomplete hooks payload", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(sb)
	})
	mux.HandleFunc("GET /v1/sandboxes", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"sandboxes": []client.Sandbox{sb}})
	})
	mux.HandleFunc("GET /v1/sandboxes/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "sbx_missing" {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": "not_found", "message": "not found"})
			return
		}
		_ = json.NewEncoder(w).Encode(sb)
	})
	mux.HandleFunc("POST /v1/sandboxes/{id}", func(w http.ResponseWriter, r *http.Request) {
		// Go 1.22+ pattern `{id}` receives `{id}:start` etc. cleanly
		idAndAct := r.PathValue("id")
		_, act, _ := strings.Cut(idAndAct, ":")
		lastAction = act
		cp := sb
		switch act {
		case "start", "resume", "restart":
			cp.State = "running"
		case "pause":
			cp.State = "paused"
		case "stop", "hydrate":
			cp.State = "stopped"
		case "evict":
			var er client.EvictSandboxRequest
			if r.ContentLength > 0 {
				if err := json.NewDecoder(r.Body).Decode(&er); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			cp.State = "cold"
		case "clone":
			var creq client.CloneSandboxRequest
			if err := json.NewDecoder(r.Body).Decode(&creq); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if creq.Name == "" || creq.IncludeHome == nil || *creq.IncludeHome {
				http.Error(w, "unexpected clone payload", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(client.CheckpointJobResponse{
				JobID: "job_clone1",
				Job:   client.Job{ID: "job_clone1", Status: "queued"},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(cp)
	})
	mux.HandleFunc("GET /v1/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		resBytes, _ := json.Marshal(client.CloneSandboxResult{
			Sandbox: &client.Sandbox{ID: "sbx_cloned1", Name: "cloned-box", State: "cold"},
		})
		_ = json.NewEncoder(w).Encode(client.Job{
			ID:     r.PathValue("id"),
			Status: "completed",
			Result: resBytes,
		})
	})
	mux.HandleFunc("DELETE /v1/sandboxes/{id}", func(w http.ResponseWriter, r *http.Request) {
		lastPurge = r.URL.Query().Get("purge") == "true"
		cp := sb
		cp.State = "deleted"
		_ = json.NewEncoder(w).Encode(cp)
	})
	mux.HandleFunc("GET /v1/sandboxes/{id}/ports", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(client.PortsResponse{
			SandboxID: r.PathValue("id"),
			Ports: []client.ListeningPort{
				{Port: 8080, Protocol: "tcp", Address: "0.0.0.0", State: "LISTEN", Inode: 9001, UID: 10000},
			},
		})
	})
	mux.HandleFunc("POST /v1/sandboxes/{id}/exec", func(w http.ResponseWriter, r *http.Request) {
		var req client.ExecRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		lastExecCmd = append([]string(nil), req.Cmd...)
		w.Header().Set("Content-Type", "application/x-ndjson")
		exit := 42
		frames := []client.ExecEvent{
			{Type: "stdout", Data: []byte("out-line\n"), TS: now},
			{Type: "stderr", Data: []byte("err-line\n"), TS: now},
			{Type: "exit", ExitCode: &exit, DurationMS: 5, TS: now},
		}
		for _, f := range frames {
			b, _ := json.Marshal(f)
			_, _ = w.Write(append(b, '\n'))
		}
	})
	mux.HandleFunc("GET /v1/sandboxes/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("follow") == "true" {
			w.Header().Set("Content-Type", "application/x-ndjson")
			b, _ := json.Marshal(client.LogEntry{TS: now, Line: "streamed-log-line"})
			_, _ = w.Write(append(b, '\n'))
			return
		}
		_ = json.NewEncoder(w).Encode(client.LogsResponse{
			SandboxID: r.PathValue("id"),
			Entries: []client.LogEntry{
				{TS: now, Line: "init started"},
				{TS: now, Line: "bearer=[REDACTED]"},
			},
			Truncated: false,
		})
	})
	mux.HandleFunc("GET /v1/sandboxes/{id}/terminal", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = conn.CloseNow() }()
		sendFrame := func(ev client.TerminalEvent) {
			b, _ := json.Marshal(ev)
			_ = conn.Write(r.Context(), websocket.MessageText, b)
		}
		sendFrame(client.TerminalEvent{Type: "ready", SessionID: "pts_cli1", Cols: 80, Rows: 24, TS: now})
		_, raw, err := conn.Read(r.Context())
		if err == nil {
			var msg client.TerminalMessage
			_ = json.Unmarshal(raw, &msg)
			sendFrame(client.TerminalEvent{Type: "data", Data: []byte("tty-echo:" + string(msg.Data)), TS: now})
		}
		exit := 7
		sendFrame(client.TerminalEvent{Type: "exit", ExitCode: &exit, TS: now})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	t.Run("create and ls and inspect", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := Run(t.Context(), []string{
			"--host", ts.URL, "-o", "json", "create",
			"--owner", "u_cli", "--name", "dev-box", "--username", "alice",
			"--toolchain", "go,python-3.12", "--env", "FOO=bar=1", "--memory-mb", "1024",
			"--hook-pre-start", "https://hearth.example/pre", "--hook-post-stop", "https://hearth.example/post", "--hook-secret-ref", "hearth.key",
		}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("create code=%d stderr=%s", code, errBuf.String())
		}
		var got client.Sandbox
		if err := json.Unmarshal(out.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.ID != sb.ID {
			t.Fatalf("got ID=%q, want %q", got.ID, sb.ID)
		}

		// Missing required flags -> ExitUsage
		out.Reset()
		errBuf.Reset()
		if c := Run(t.Context(), []string{"--host", ts.URL, "create", "--owner", "u_cli"}, &out, &errBuf); c != ExitUsage {
			t.Fatalf("missing create flags exit=%d, want %d", c, ExitUsage)
		}

		// ls table
		out.Reset()
		errBuf.Reset()
		if c := Run(t.Context(), []string{"--host", ts.URL, "ls"}, &out, &errBuf); c != ExitOK || !strings.Contains(out.String(), sb.ID) {
			t.Fatalf("ls code=%d out=%s err=%s", c, out.String(), errBuf.String())
		}

		// inspect missing -> ExitNotFound
		out.Reset()
		errBuf.Reset()
		if c := Run(t.Context(), []string{"--host", ts.URL, "inspect", "sbx_missing"}, &out, &errBuf); c != ExitNotFound {
			t.Fatalf("inspect missing code=%d, want %d", c, ExitNotFound)
		}
	})

	t.Run("lifecycle rm and ports", func(t *testing.T) {
		for _, act := range []string{"start", "pause", "resume", "restart", "stop", "evict", "hydrate"} {
			var out, errBuf bytes.Buffer
			if c := Run(t.Context(), []string{"--host", ts.URL, act, sb.ID}, &out, &errBuf); c != ExitOK {
				t.Fatalf("%s code=%d err=%s", act, c, errBuf.String())
			}
			if lastAction != act {
				t.Fatalf("lastAction=%q, want %q", lastAction, act)
			}
		}

		// evict --no-checkpoint flag accepted cleanly
		{
			var out, errBuf bytes.Buffer
			if c := Run(t.Context(), []string{"--host", ts.URL, "evict", "--no-checkpoint", sb.ID}, &out, &errBuf); c != ExitOK {
				t.Fatalf("evict --no-checkpoint code=%d err=%s", c, errBuf.String())
			}
		}

		var out, errBuf bytes.Buffer
		if c := Run(t.Context(), []string{"--host", ts.URL, "clone", "--name", "cloned-box", "--no-home", sb.ID}, &out, &errBuf); c != ExitOK || !strings.Contains(out.String(), "sbx_cloned1") {
			t.Fatalf("clone code=%d out=%s err=%s", c, out.String(), errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		if c := Run(t.Context(), []string{"--host", ts.URL, "ports", sb.ID}, &out, &errBuf); c != ExitOK || !strings.Contains(out.String(), "8080") {
			t.Fatalf("ports code=%d out=%s err=%s", c, out.String(), errBuf.String())
		}

		out.Reset()
		if c := Run(t.Context(), []string{"--host", ts.URL, "rm", sb.ID, "--purge"}, &out, &errBuf); c != ExitOK || !lastPurge {
			t.Fatalf("rm --purge code=%d lastPurge=%v err=%s", c, lastPurge, errBuf.String())
		}
	})

	t.Run("exec preserves argv and streams and exit code", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		// Ensure flags after `--` (like `-la`) go verbatim to remote command, not strata!
		code := Run(t.Context(), []string{"--host", ts.URL, "exec", sb.ID, "--user", "alice", "--", "ls", "-la", "/home/alice"}, &out, &errBuf)
		if code != 42 {
			t.Fatalf("exec exit=%d, want 42; stderr=%s", code, errBuf.String())
		}
		if !slices.Equal(lastExecCmd, []string{"ls", "-la", "/home/alice"}) {
			t.Fatalf("exec Cmd=%v, want [ls -la /home/alice]", lastExecCmd)
		}
		if out.String() != "out-line\n" || errBuf.String() != "err-line\n" {
			t.Fatalf("exec stdout=%q stderr=%q", out.String(), errBuf.String())
		}
		// Missing `--` -> ExitUsage
		if c := Run(t.Context(), []string{"--host", ts.URL, "exec", sb.ID, "ls"}, &out, &errBuf); c != ExitUsage {
			t.Fatalf("exec without `--` code=%d, want %d", c, ExitUsage)
		}
	})

	t.Run("shell non-tty streams stdin/stdout and returns exit code", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		in := strings.NewReader("whoami\n")
		code := RunIO(t.Context(), []string{"--host", ts.URL, "shell", sb.ID}, in, &out, &errBuf)
		if code != 7 {
			t.Fatalf("shell exit=%d, want 7; out=%s stderr=%s", code, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "tty-echo:whoami\n") {
			t.Fatalf("shell output=%q, want tty-echo:whoami", out.String())
		}
	})

	t.Run("logs queries text, json, and follows live stream", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if c := Run(t.Context(), []string{"--host", ts.URL, "logs", "--tail", "50", sb.ID}, &out, &errBuf); c != ExitOK {
			t.Fatalf("logs text code=%d stderr=%s", c, errBuf.String())
		}
		if !strings.Contains(out.String(), "init started") || !strings.Contains(out.String(), "bearer=[REDACTED]") {
			t.Fatalf("unexpected logs output:\n%s", out.String())
		}

		out.Reset()
		if c := Run(t.Context(), []string{"--host", ts.URL, "-o", "json", "logs", sb.ID}, &out, &errBuf); c != ExitOK {
			t.Fatalf("logs json code=%d stderr=%s", c, errBuf.String())
		}
		var resp client.LogsResponse
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || len(resp.Entries) != 2 {
			t.Fatalf("unexpected json logs response (%v): %s", err, out.String())
		}

		out.Reset()
		if c := Run(t.Context(), []string{"--host", ts.URL, "logs", "--follow", sb.ID}, &out, &errBuf); c != ExitOK {
			t.Fatalf("logs follow code=%d stderr=%s", c, errBuf.String())
		}
		if !strings.Contains(out.String(), "streamed-log-line") {
			t.Fatalf("expected streamed-log-line, got:\n%s", out.String())
		}
	})

	t.Run("completions list sandbox subcommands", func(t *testing.T) {
		for _, sh := range []string{"bash", "zsh", "fish"} {
			var out, errBuf bytes.Buffer
			if c := Run(t.Context(), []string{"completion", sh}, &out, &errBuf); c != ExitOK ||
				!strings.Contains(out.String(), "shell") ||
				!strings.Contains(out.String(), "ports") ||
				!strings.Contains(out.String(), "logs") {
				t.Fatalf("completion %s missing commands: code=%d out=%s", sh, c, out.String())
			}
		}
	})
	_ = fmt.Sprint()
}
