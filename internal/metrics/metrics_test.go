package metrics

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/stats"
)

type stubSrc struct{ list []*sandbox.Sandbox }

func (s *stubSrc) List(_ context.Context, _ sandbox.ListFilter) ([]*sandbox.Sandbox, error) {
	return s.list, nil
}

func TestPrometheusExpositionCardinalityAndAuth(t *testing.T) {
	var list []*sandbox.Sandbox
	for i := 0; i < 5; i++ {
		list = append(list, &sandbox.Sandbox{
			ID:      fmt.Sprintf("sbx_metric%016d", i),
			OwnerID: "secret-tenant-name",
			State:   sandbox.StateRunning,
			Limits:  sandbox.Limits{MemoryMB: 256, CPUMillis: 500},
		})
	}
	col := stats.NewCollector(stats.Options{Sandboxes: &stubSrc{list: list}})
	col.CollectOnce(context.Background())

	reg := NewRegistry("0.1.0-test", col, 2)
	reg.IncGCRun(false)
	reg.IncHookResult(true)
	reg.IncHookResult(false)

	var buf bytes.Buffer
	reg.WritePrometheus(&buf)
	out := buf.String()

	if !strings.Contains(out, `strata_build_info{version="0.1.0-test"} 1`) {
		t.Fatalf("missing build info:\n%s", out)
	}
	if !strings.Contains(out, "strata_metrics_sandboxes_omitted 3") {
		t.Fatalf("expected 3 omitted sandboxes due to cap=2:\n%s", out)
	}
	if strings.Contains(out, "secret-tenant-name") {
		t.Fatalf("raw owner_id leaked into Prometheus labels:\n%s", out)
	}
	if got := strings.Count(out, "strata_sandbox_memory_bytes{"); got != 2 {
		t.Fatalf("expected 2 sandbox memory series, got %d", got)
	}

	// Auth check on metrics handler.
	tokFile := filepath.Join(t.TempDir(), "metrics.tok")
	if err := os.WriteFile(tokFile, []byte("prom-secret-token\n"), 0o600); err != nil {
		t.Fatalf("write tokFile: %v", err)
	}
	h, err := reg.Handler(tokFile)
	if err != nil {
		t.Fatalf("Handler: %v", err)
	}

	rUnauth := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	recUnauth := httptest.NewRecorder()
	h.ServeHTTP(recUnauth, rUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", recUnauth.Code)
	}

	rAuth := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/metrics", nil)
	rAuth.Header.Set("Authorization", "Bearer prom-secret-token")
	recAuth := httptest.NewRecorder()
	h.ServeHTTP(recAuth, rAuth)
	if recAuth.Code != http.StatusOK || !strings.Contains(recAuth.Body.String(), "strata_daemon_healthy 1") {
		t.Fatalf("expected 200 with valid bearer token, got %d", recAuth.Code)
	}
}
