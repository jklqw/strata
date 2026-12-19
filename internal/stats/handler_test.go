package stats

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/sandbox"
)

func TestStatsHTTPAPIAndSSECap(t *testing.T) {
	now := time.Now().UTC()
	sb := &sandbox.Sandbox{
		ID:      "sbx_api00000000000000000001",
		OwnerID: "owner-a",
		State:   sandbox.StateRunning,
		Limits:  sandbox.Limits{MemoryMB: 512, CPUMillis: 1000},
	}
	col := NewCollector(Options{
		Sandboxes: &fakeSandboxSource{list: []*sandbox.Sandbox{sb}},
		Cgroups: &fakeCgroupReader{snap: map[string]CgroupSnapshot{
			sb.ID: {MemCurrentBytes: 2048, CPUUsageUsec: 50000, PIDsCurrent: 5},
		}},
		Now: func() time.Time { return now },
	})
	col.CollectOnce(context.Background())

	h := NewHandler(col)
	h.maxPerSandbox = 1
	mux := http.NewServeMux()
	h.Register(mux)

	// GET /v1/sandboxes/{id}/stats?history=10
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/sandboxes/"+sb.ID+"/stats?history=10", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET stats status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got struct {
		SandboxID string   `json:"sandbox_id"`
		Latest    *Sample  `json:"latest"`
		History   []Sample `json:"history"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	if got.Latest == nil || got.Latest.MemCurrentBytes != 2048 || len(got.History) != 1 {
		t.Fatalf("unexpected stats response: %+v", got)
	}

	// GET /v1/stats?owner=owner-a
	reqList := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/stats?owner=owner-a", nil)
	recList := httptest.NewRecorder()
	mux.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), sb.ID) {
		t.Fatalf("GET /v1/stats failed: %d %s", recList.Code, recList.Body.String())
	}

	// Per-sandbox SSE stream cap rejects second concurrent stream with 429.
	if !h.tryAcquireStream(sb.ID) {
		t.Fatal("first acquire should succeed")
	}
	defer h.releaseStream(sb.ID)

	reqSSE := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/sandboxes/"+sb.ID+"/stats/stream", nil)
	recSSE := httptest.NewRecorder()
	mux.ServeHTTP(recSSE, reqSSE)
	if recSSE.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on second SSE stream, got %d", recSSE.Code)
	}
}
