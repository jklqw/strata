package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func TestCLIVersionHostEventsAgainstFakeServer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.HealthStatus{Status: "ok"})
	})
	mux.HandleFunc("GET /v1/host", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.HostInfo{
			Hostname:      "fake-host",
			Kernel:        "6.8.0",
			Arch:          "amd64",
			Driver:        "crun",
			QuotaMode:     "xfs-prjquota",
			DataDir:       "/var/lib/strata",
			CPUCores:      8,
			MemoryTotalMB: 16384,
			DiskTotalMB:   102400,
			DiskFreeMB:    90000,
			ChecksPassed:  true,
		})
	})
	mux.HandleFunc("GET /v1/events", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Last-Event-ID") != "10" {
			http.Error(w, "expected Last-Event-ID 10", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		ev := client.Event{
			Seq:       11,
			Type:      "sandbox.state_changed",
			OwnerID:   "u_1",
			SandboxID: "sbx_1",
			CreatedAt: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC),
		}
		raw, _ := json.Marshal(ev)
		_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, raw)
		flusher.Flush()
	})
	mux.HandleFunc("GET /v1/forbidden", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	t.Run("version json with server check", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := Run(t.Context(), []string{"--host", ts.URL, "-o", "json", "version", "--server"}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("exit code = %d, stderr=%s", code, errBuf.String())
		}
		var decoded map[string]any
		if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
			t.Fatalf("unmarshal version JSON: %v", err)
		}
		if decoded["daemon_status"] != "ok" {
			t.Fatalf("daemon_status = %v, want ok", decoded["daemon_status"])
		}
	})

	t.Run("host table and json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := Run(t.Context(), []string{"host", "--host", ts.URL}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("host table exit=%d stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "fake-host") || !strings.Contains(out.String(), "xfs-prjquota") {
			t.Fatalf("unexpected host table output:\n%s", out.String())
		}

		out.Reset()
		code = Run(t.Context(), []string{"--host", ts.URL, "-o", "json", "host"}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("host json exit=%d stderr=%s", code, errBuf.String())
		}
		var info client.HostInfo
		if err := json.Unmarshal(out.Bytes(), &info); err != nil {
			t.Fatalf("unmarshal host JSON: %v", err)
		}
		if info.Hostname != "fake-host" || info.CPUCores != 8 {
			t.Fatalf("unexpected HostInfo: %+v", info)
		}
	})

	t.Run("events json with after and limit", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := Run(t.Context(), []string{"events", "--host", ts.URL, "-o", "json", "--after", "10", "--limit", "1"}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("events exit=%d stderr=%s", code, errBuf.String())
		}
		var ev client.Event
		if err := json.Unmarshal(out.Bytes(), &ev); err != nil {
			t.Fatalf("unmarshal event JSON: %v\nraw=%s", err, out.String())
		}
		if ev.Seq != 11 || ev.SandboxID != "sbx_1" {
			t.Fatalf("unexpected event: %+v", ev)
		}
	})

	t.Run("completion and usage error codes", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := Run(t.Context(), []string{"completion", "bash"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "complete -F") {
			t.Fatalf("bash completion failed: code=%d out=%s", code, out.String())
		}
		if code := Run(t.Context(), []string{"unknown-cmd"}, &out, &errBuf); code != ExitUsage {
			t.Fatalf("unknown cmd code = %d, want %d", code, ExitUsage)
		}
	})
}

func TestCLIDoctorRemotePassAndFail(t *testing.T) {
	var passed bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/host" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		status := "pass"
		if !passed {
			status = "fail"
		}
		_ = json.NewEncoder(w).Encode(client.HostInfo{
			Hostname:     "vm-host",
			Kernel:       "6.8.0-147-generic",
			Arch:         "amd64",
			Driver:       "crun",
			QuotaMode:    "xfs-prjquota",
			DataDir:      "/var/lib/strata",
			ChecksPassed: passed,
			Checks: []client.HostCheck{
				{Name: "kernel", Status: status, Message: "kernel check"},
				{Name: "storage_encryption", Status: "warn", Message: "unencrypted data_dir"},
			},
		})
	}))
	defer ts.Close()

	passed = true
	var out, errBuf bytes.Buffer
	code := Run(t.Context(), []string{"doctor", "--remote", "--host", ts.URL}, &out, &errBuf)
	if code != ExitOK {
		t.Fatalf("doctor pass/warn exit=%d, want 0 (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "WARN") || !strings.Contains(out.String(), "storage_encryption") {
		t.Fatalf("expected warning in doctor table output:\n%s", out.String())
	}

	passed = false
	out.Reset()
	errBuf.Reset()
	code = Run(t.Context(), []string{"doctor", "--remote", "--host", ts.URL, "-o", "json"}, &out, &errBuf)
	if code != ExitDoctorFail {
		t.Fatalf("doctor fail exit=%d, want %d", code, ExitDoctorFail)
	}
	var rep client.HostInfo
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("decode doctor json: %v", err)
	}
	if rep.ChecksPassed {
		t.Fatalf("expected ChecksPassed=false")
	}
}
