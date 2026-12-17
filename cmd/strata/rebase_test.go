package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jklqw/strata/pkg/client"
)

func TestRebaseCLIWarningAndFailedExitCode(t *testing.T) {
	status := "dry_run"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx_r1:rebase":
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(client.RebaseJobResponse{
				JobID:        "job_r1",
				Experimental: true,
				Job:          client.Job{ID: "job_r1", Status: "queued"},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/jobs/job_r1":
			rep, _ := json.Marshal(client.RebaseReport{
				Experimental:       true,
				Status:             status,
				SourceSandboxID:    "sbx_r1",
				SourceCheckpointID: "cp_r1",
				Plan: client.RebasePlan{
					Experimental: true,
					FromImage:    "ubuntu-24.04@1.0.1",
					ToImage:      "ubuntu-24.04@1.0.2",
					ToInstall:    []string{"tree"},
				},
			})
			_ = json.NewEncoder(w).Encode(client.Job{
				ID:     "job_r1",
				Status: "completed",
				Result: rep,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	var stdout, stderr bytes.Buffer
	code := RunIO(t.Context(), []string{"--host", ts.URL, "rebase", "--to-image", "ubuntu-24.04@1.0.2", "sbx_r1"}, strings.NewReader(""), &stdout, &stderr)
	if code != ExitOK {
		t.Fatalf("dry-run rebase CLI exit=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "EXPERIMENTAL") || !strings.Contains(stdout.String(), "tree") {
		t.Fatalf("unexpected CLI output stdout=%q stderr=%q", stdout.String(), stderr.String())
	}

	status = "rebase_failed"
	stdout.Reset()
	stderr.Reset()
	code = RunIO(t.Context(), []string{"--host", ts.URL, "rebase", "--to-image", "ubuntu-24.04@1.0.2", "--name", "sbx-new", "--apply", "sbx_r1"}, strings.NewReader(""), &stdout, &stderr)
	if code == ExitOK {
		t.Fatalf("expected non-zero exit when report status=rebase_failed")
	}
}
