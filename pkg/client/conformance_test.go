package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientOpenAPIConformance(t *testing.T) {
	t.Parallel()
	var gotIdemKey string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sbx_1/stats":
			_ = json.NewEncoder(w).Encode(SandboxStatsResponse{
				SandboxID: "sbx_1",
				Latest: &SandboxStatsSample{
					SandboxID:       "sbx_1",
					OwnerID:         "u_1",
					State:           "running",
					MemCurrentBytes: 64 << 20,
					CPUPercent:      12.5,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/sandboxes/sbx_1/oom":
			_ = json.NewEncoder(w).Encode(OOMHistoryResponse{
				SandboxID: "sbx_1",
				Events: []OOMEvent{{
					ID:           1,
					SandboxID:    "sbx_1",
					OwnerID:      "u_1",
					OOMCount:     1,
					OOMKillCount: 1,
					ActionTaken:  "none",
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx_1/checkpoints":
			gotIdemKey = r.Header.Get("Idempotency-Key")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(CheckpointJobResponse{JobID: "job_cp_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/sandboxes/sbx_full:start":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":       "capacity_exceeded",
				"message":    "memory budget exhausted",
				"details":    map[string]any{"resource": "memory_mb", "candidates": []string{"sbx_1"}},
				"request_id": "req_conf_1",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code":       "not_found",
				"message":    "unknown route",
				"request_id": "req_404",
			})
		}
	}))
	defer srv.Close()

	cl, err := New(Options{Host: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	st, err := cl.SandboxStats(ctx, "sbx_1", 10)
	if err != nil || st.Latest == nil || st.Latest.MemCurrentBytes != 64<<20 {
		t.Fatalf("unexpected stats response: %+v err=%v", st, err)
	}

	oom, err := cl.ListOOMEvents(ctx, "sbx_1")
	if err != nil || len(oom.Events) != 1 || oom.Events[0].OOMKillCount != 1 {
		t.Fatalf("unexpected OOM response: %+v err=%v", oom, err)
	}

	job, err := cl.CreateCheckpoint(ctx, "sbx_1", CreateCheckpointRequest{Scope: "both"}, "idem-123")
	if err != nil || job.JobID != "job_cp_1" || gotIdemKey != "idem-123" {
		t.Fatalf("unexpected checkpoint job or idempotency key: job=%+v key=%q err=%v", job, gotIdemKey, err)
	}

	_, err = cl.StartSandbox(ctx, "sbx_full")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict || apiErr.Code != "capacity_exceeded" || apiErr.RequestID != "req_conf_1" {
		t.Fatalf("expected structured 409 APIError, got %v", err)
	}
}
