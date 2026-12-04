package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func TestClientHealthHostEventsAndErrors(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":       "unauthorized",
				"message":    "missing bearer",
				"request_id": "req_abc",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(client.HealthStatus{Status: "ok"})
	})
	mux.HandleFunc("GET /v1/host", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.HostInfo{
			Hostname:      "strata-dev",
			Kernel:        "6.8.0-147-generic",
			Arch:          "x86_64",
			Driver:        "crun",
			QuotaMode:     "xfs-prjquota",
			DataDir:       "/var/lib/strata",
			CPUCores:      4,
			MemoryTotalMB: 7936,
			DiskTotalMB:   20480,
			DiskFreeMB:    18000,
			ChecksPassed:  true,
		})
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Last-Event-ID") != "5" {
			http.Error(w, "missing Last-Event-ID", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		ev := client.Event{
			Seq:       6,
			Type:      "job.completed",
			OwnerID:   "u_1",
			JobID:     "job_1",
			CreatedAt: time.Now().UTC(),
		}
		raw, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, raw)
		flusher.Flush()
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// Unauthenticated -> APIError 401.
	badClient, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatalf("New badClient: %v", err)
	}
	if _, err := badClient.Healthz(t.Context()); err == nil {
		t.Fatal("expected error for unauthorized request")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != 401 || apiErr.Code != "unauthorized" {
			t.Fatalf("unexpected error: %v", err)
		}
	}

	c, err := client.New(client.Options{Host: ts.URL, BearerToken: "tok-123"})
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	hz, err := c.Healthz(t.Context())
	if err != nil || hz.Status != "ok" {
		t.Fatalf("Healthz = %+v, err=%v", hz, err)
	}
	hostInfo, err := c.Host(t.Context())
	if err != nil || hostInfo.Driver != "crun" || !hostInfo.ChecksPassed {
		t.Fatalf("Host = %+v, err=%v", hostInfo, err)
	}

	var got []client.Event
	streamCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	err = c.StreamEvents(streamCtx, client.EventStreamOptions{AfterSeq: 5, HasAfter: true}, func(ev client.Event) error {
		got = append(got, ev)
		cancel()
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("StreamEvents failed: %v", err)
	}
	if len(got) != 1 || got[0].Seq != 6 || got[0].Type != "job.completed" {
		t.Fatalf("got events %+v, want seq 6 job.completed", got)
	}
}

func TestClientJobMethods(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/jobs/job_1", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.Job{
			ID:          "job_1",
			Kind:        "checkpoint",
			Status:      "running",
			ProgressPct: 50,
			ProgressMsg: "uploading",
		})
	})
	mux.HandleFunc("POST /v1/jobs/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/jobs/job_1:cancel" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(client.Job{
			ID:              "job_1",
			Kind:            "checkpoint",
			Status:          "running",
			CancelRequested: true,
		})
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatalf("New client: %v", err)
	}
	j, err := c.GetJob(t.Context(), "job_1")
	if err != nil || j.ProgressPct != 50 || j.Status != "running" {
		t.Fatalf("GetJob = %+v, err=%v", j, err)
	}
	cj, err := c.CancelJob(t.Context(), "job_1")
	if err != nil || !cj.CancelRequested {
		t.Fatalf("CancelJob = %+v, err=%v", cj, err)
	}
}

func TestClientSandboxLifecycleMethods(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sandboxes/sbx_1:start":
			_ = json.NewEncoder(w).Encode(client.Sandbox{ID: "sbx_1", State: "running"})
		case "/v1/sandboxes/sbx_1:pause":
			_ = json.NewEncoder(w).Encode(client.Sandbox{ID: "sbx_1", State: "paused"})
		case "/v1/sandboxes/sbx_1:resume":
			_ = json.NewEncoder(w).Encode(client.Sandbox{ID: "sbx_1", State: "running"})
		case "/v1/sandboxes/sbx_1:restart":
			_ = json.NewEncoder(w).Encode(client.Sandbox{ID: "sbx_1", State: "running"})
		case "/v1/sandboxes/sbx_1:stop":
			_ = json.NewEncoder(w).Encode(client.Sandbox{ID: "sbx_1", State: "stopped"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	if sb, err := c.StartSandbox(t.Context(), "sbx_1"); err != nil || sb.State != "running" {
		t.Fatalf("StartSandbox = %+v, err=%v", sb, err)
	}
	if sb, err := c.PauseSandbox(t.Context(), "sbx_1"); err != nil || sb.State != "paused" {
		t.Fatalf("PauseSandbox = %+v, err=%v", sb, err)
	}
	if sb, err := c.ResumeSandbox(t.Context(), "sbx_1"); err != nil || sb.State != "running" {
		t.Fatalf("ResumeSandbox = %+v, err=%v", sb, err)
	}
	if sb, err := c.RestartSandbox(t.Context(), "sbx_1"); err != nil || sb.State != "running" {
		t.Fatalf("RestartSandbox = %+v, err=%v", sb, err)
	}
	if sb, err := c.StopSandbox(t.Context(), "sbx_1"); err != nil || sb.State != "stopped" {
		t.Fatalf("StopSandbox = %+v, err=%v", sb, err)
	}
}

func TestClientExec(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes/sbx_1/exec", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(`{"type":"stdout","data":"b2sK","ts":"2026-12-04T00:00:00Z"}` + "\n"))
		_, _ = w.Write([]byte(`{"type":"stderr","data":"d2Fybgo=","ts":"2026-12-04T00:00:00Z"}` + "\n"))
		_, _ = w.Write([]byte(`{"type":"exit","exit_code":3,"duration_ms":5,"ts":"2026-12-04T00:00:00Z"}` + "\n"))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.Exec(t.Context(), "sbx_1", client.ExecRequest{Cmd: []string{"/bin/echo", "ok"}})
	if err != nil {
		t.Fatalf("Client.Exec: %v", err)
	}
	if string(res.Stdout) != "ok\n" || string(res.Stderr) != "warn\n" || res.ExitCode != 3 {
		t.Fatalf("unexpected Exec result: out=%q err=%q code=%d", res.Stdout, res.Stderr, res.ExitCode)
	}
}

func TestClientDialTerminal(t *testing.T) {
	t.Parallel()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/sandboxes/sbx_1/terminal", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("cols") != "90" {
			http.Error(w, `{"code":"bad_cols","message":"expected 90","request_id":"req_1"}`, http.StatusBadRequest)
			return
		}
		http.Error(w, `{"code":"too_many_sessions","message":"cap reached","request_id":"req_2"}`, http.StatusTooManyRequests)
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	c, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DialTerminal(t.Context(), "sbx_1", client.TerminalOptions{Cols: 90, Rows: 30}); err == nil {
		t.Fatal("expected APIError on 429 terminal upgrade")
	} else {
		var apiErr *client.APIError
		if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusTooManyRequests || apiErr.Code != "too_many_sessions" {
			t.Fatalf("expected 429 too_many_sessions APIError, got %v", err)
		}
	}
}
