package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
)

type recordingAuditLogger struct {
	mu      sync.Mutex
	entries []AuditEntry
}

func (r *recordingAuditLogger) RecordAPI(_ context.Context, entry AuditEntry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, entry)
	return nil
}

func TestRateLimiterBudgetsAndBoundedEviction(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(RateLimiterOptions{
		ReadRPS:     2,
		ReadBurst:   2,
		MutateRPS:   1,
		MutateBurst: 1,
		MaxClients:  2,
		Now:         func() time.Time { return now },
	})

	if ok, _ := rl.Allow("unix:uid=1000", false); !ok {
		t.Fatal("first read should be allowed")
	}
	if ok, _ := rl.Allow("unix:uid=1000", false); !ok {
		t.Fatal("second read should be allowed")
	}
	if ok, retry := rl.Allow("unix:uid=1000", false); ok || retry < 1 {
		t.Fatalf("third read should be rate limited with Retry-After >= 1, got ok=%v retry=%d", ok, retry)
	}
	// Separate mutate budget must still allow 1 request.
	if ok, _ := rl.Allow("unix:uid=1000", true); !ok {
		t.Fatal("mutate budget should be independent of read budget")
	}
	// Bounded map eviction must keep len(buckets) <= maxClients.
	for i := 0; i < 10; i++ {
		_, _ = rl.Allow("unix:uid="+string(rune('a'+i)), false)
	}
	rl.mu.Lock()
	gotLen := len(rl.buckets)
	rl.mu.Unlock()
	if gotLen > 2 {
		t.Fatalf("expected bounded bucket map <= 2, got %d", gotLen)
	}
}

func TestAPIHardeningVersioningSizeCapsRateLimitAndAudit(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	cfg.Listen.UnixGroup = ""
	cfg.Listen.MaxRequestBytes = 64
	cfg.Listen.RateLimitReadRPS = 100
	cfg.Listen.RateLimitReadBurst = 100
	cfg.Listen.RateLimitMutateRPS = 1
	cfg.Listen.RateLimitMutateBurst = 2

	audit := &recordingAuditLogger{}
	srv, err := NewServer(ServerOptions{
		Config:      cfg,
		AuditLogger: audit,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		mux.HandleFunc("POST /v1/sandboxes/{idAction}", func(w http.ResponseWriter, _ *http.Request) {
			WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		})
		mux.HandleFunc("GET /v1/sandboxes/{id}", func(w http.ResponseWriter, _ *http.Request) {
			WriteJSON(w, http.StatusOK, map[string]string{"id": "sbx_1"})
		})
	})

	h := srv.Handler()
	authed := func(r *http.Request) *http.Request {
		return r.WithContext(WithPeerIdentity(r.Context(), &PeerIdentity{
			Transport: "unix",
			UID:       0,
			HasUnixID: true,
		}))
	}

	// 1. Unknown route returns structured 404 JSON envelope.
	rec404 := httptest.NewRecorder()
	h.ServeHTTP(rec404, authed(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v2/unknown", nil)))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", rec404.Code)
	}
	var env ErrorResponse
	if err := json.Unmarshal(rec404.Body.Bytes(), &env); err != nil || env.Code != "not_found" || env.RequestID == "" {
		t.Fatalf("unexpected 404 error envelope: %+v err=%v", env, err)
	}

	// 2. Oversized request body returns 413 payload_too_large.
	big := bytes.Repeat([]byte("a"), 128)
	req413 := authed(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/sandboxes/sbx_1:start", bytes.NewReader(big)))
	req413.Header.Set("Authorization", "Bearer super-secret-token-never-log")
	rec413 := httptest.NewRecorder()
	h.ServeHTTP(rec413, req413)
	if rec413.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec413.Code)
	}

	// 3. Normal GET does not write audit entry.
	recGet := httptest.NewRecorder()
	h.ServeHTTP(recGet, authed(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/sandboxes/sbx_1", nil)))
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 GET, got %d", recGet.Code)
	}

	// 4. Normal POST succeeds and writes secret-free audit entry.
	recPost := httptest.NewRecorder()
	reqPost := authed(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/sandboxes/sbx_1:start?owner=u_1", strings.NewReader("{}")))
	reqPost.Header.Set("Authorization", "Bearer super-secret-token-never-log")
	h.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusOK {
		t.Fatalf("expected 200 POST, got %d", recPost.Code)
	}

	// 5. Third mutating request exceeds burst=2 -> 429 rate_limited with Retry-After.
	rec429 := httptest.NewRecorder()
	h.ServeHTTP(rec429, authed(httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/sandboxes/sbx_1:start", strings.NewReader("{}"))))
	if rec429.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", rec429.Code)
	}
	if rec429.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429")
	}

	// 6. /healthz stays exempt from rate limiting.
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, authed(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/healthz", nil)))
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", recHealth.Code)
	}

	audit.mu.Lock()
	defer audit.mu.Unlock()
	if len(audit.entries) != 2 {
		t.Fatalf("expected 2 audit entries (413 POST + 200 POST, not GET or 429), got %d: %+v", len(audit.entries), audit.entries)
	}
	for _, e := range audit.entries {
		if e.SandboxID != "sbx_1" || e.Actor != "unix:uid=0" || e.RequestID == "" {
			t.Fatalf("unexpected audit entry: %+v", e)
		}
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), "super-secret-token") {
			t.Fatalf("raw secret leaked into audit entry: %s", string(raw))
		}
	}
}

func TestActorKeyNeverLeaksRawBearerSecret(t *testing.T) {
	t.Parallel()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/v1/host", nil)
	req.Header.Set("Authorization", "Bearer top-secret-value-xyz")
	req = req.WithContext(WithVerifiedIdentity(req.Context(), &PeerIdentity{
		Transport: "tcp-tls",
		Subject:   "bearer",
	}))
	if got := ActorKey(req); got != "tcp-tls:bearer" || strings.Contains(got, "top-secret-value") {
		t.Fatalf("unexpected ActorKey for tcp-tls bearer: %q", got)
	}
}
