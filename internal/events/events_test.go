package events_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/store"
)

func TestPersistedRingCapacityAndRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "strata.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	bus := events.NewBus(st, 5)

	for i := 1; i <= 12; i++ {
		_, err := bus.Publish(ctx, events.Event{
			Type:      events.EventSandboxStateChanged,
			OwnerID:   "u_1",
			SandboxID: fmt.Sprintf("sbx_%d", i),
			Payload:   json.RawMessage(fmt.Sprintf(`{"n":%d}`, i)),
		})
		if err != nil {
			t.Fatalf("Publish %d failed: %v", i, err)
		}
	}
	_ = st.Close()

	// Reopen DB to verify persistence across daemon restart.
	st2, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopen store failed: %v", err)
	}
	defer func() { _ = st2.Close() }()

	bus2 := events.NewBus(st2, 5)
	got, err := bus2.ListSince(ctx, 0, events.Filter{})
	if err != nil {
		t.Fatalf("ListSince failed: %v", err)
	}
	if len(got) != 5 {
		t.Fatalf("ring length = %d, want 5", len(got))
	}
	if got[0].Seq != 8 || got[4].Seq != 12 {
		t.Fatalf("ring seq range = [%d..%d], want [8..12]", got[0].Seq, got[4].Seq)
	}
}

func TestSSELastEventIDResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("store.Open failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	bus := events.NewBus(st, 100)
	sse := events.NewSSEHandler(bus).WithKeepalive(50 * time.Millisecond)

	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.BlobStore.LocalFS.Path = filepath.Join(cfg.DataDir, "blobs")
	cfg.Listen.Unix = ""
	cfg.Listen.TCP = ""
	logger, _ := log.New("error", "json", nil)

	mux := http.NewServeMux()
	mux.Handle("GET /v1/events", sse)
	// Also verify wiring into api.Server preserves deny-by-default auth.
	srv, err := api.NewServer(api.ServerOptions{Config: cfg, Logger: logger})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	srv.RegisterRoutes(func(m *http.ServeMux) {
		m.Handle("GET /v1/events", sse)
	})
	authReq := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v1/events", nil)
	authRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /v1/events status = %d, want 401", authRec.Code)
	}

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Live connect (no Last-Event-ID) -> read events 1 and 2.
	streamCtx1, cancel1 := context.WithCancel(ctx)
	req1, _ := http.NewRequestWithContext(streamCtx1, http.MethodGet, ts.URL+"/v1/events?owner=u_alice", nil)
	resp1, err := ts.Client().Do(req1)
	if err != nil {
		t.Fatalf("connect stream 1 failed: %v", err)
	}
	if ct := resp1.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}

	evCh1 := readSSEFrames(resp1)
	ev1, err := bus.Publish(ctx, events.Event{Type: events.EventJobQueued, OwnerID: "u_alice", JobID: "job_1"})
	if err != nil {
		t.Fatalf("publish ev1: %v", err)
	}
	// Other owner must be filtered out.
	if _, err := bus.Publish(ctx, events.Event{Type: events.EventJobQueued, OwnerID: "u_bob", JobID: "job_other"}); err != nil {
		t.Fatalf("publish bob: %v", err)
	}
	ev2, err := bus.Publish(ctx, events.Event{Type: events.EventJobStarted, OwnerID: "u_alice", JobID: "job_1"})
	if err != nil {
		t.Fatalf("publish ev2: %v", err)
	}

	f1 := nextFrame(t, evCh1)
	f2 := nextFrame(t, evCh1)
	if f1.Seq != ev1.Seq || f2.Seq != ev2.Seq {
		t.Fatalf("initial stream got seqs (%d,%d), want (%d,%d)", f1.Seq, f2.Seq, ev1.Seq, ev2.Seq)
	}
	cancel1()
	_ = resp1.Body.Close()

	// 2. While disconnected, publish events 4 and 5 for u_alice.
	ev4, err := bus.Publish(ctx, events.Event{Type: events.EventJobProgress, OwnerID: "u_alice", JobID: "job_1", Payload: json.RawMessage(`{"pct":50}`)})
	if err != nil {
		t.Fatalf("publish ev4: %v", err)
	}
	ev5, err := bus.Publish(ctx, events.Event{Type: events.EventJobCompleted, OwnerID: "u_alice", JobID: "job_1"})
	if err != nil {
		t.Fatalf("publish ev5: %v", err)
	}

	// 3. Resume with Last-Event-ID: ev2.Seq -> must replay ev4, ev5 AND stream live ev6!
	streamCtx2, cancel2 := context.WithCancel(ctx)
	defer cancel2()
	req2, _ := http.NewRequestWithContext(streamCtx2, http.MethodGet, ts.URL+"/v1/events?owner=u_alice", nil)
	req2.Header.Set("Last-Event-ID", fmt.Sprintf("%d", ev2.Seq))
	resp2, err := ts.Client().Do(req2)
	if err != nil {
		t.Fatalf("connect stream 2 failed: %v", err)
	}
	defer func() { _ = resp2.Body.Close() }()

	evCh2 := readSSEFrames(resp2)
	r4 := nextFrame(t, evCh2)
	r5 := nextFrame(t, evCh2)
	if r4.Seq != ev4.Seq || r5.Seq != ev5.Seq {
		t.Fatalf("resumed replay got seqs (%d,%d), want (%d,%d)", r4.Seq, r5.Seq, ev4.Seq, ev5.Seq)
	}

	ev6, err := bus.Publish(ctx, events.Event{Type: events.EventSandboxStateChanged, OwnerID: "u_alice", SandboxID: "sbx_9"})
	if err != nil {
		t.Fatalf("publish ev6: %v", err)
	}
	r6 := nextFrame(t, evCh2)
	if r6.Seq != ev6.Seq || r6.SandboxID != "sbx_9" {
		t.Fatalf("live after resume got %+v, want seq=%d", r6, ev6.Seq)
	}

	// 4. Invalid Last-Event-ID rejected cleanly with 400.
	reqBad, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/v1/events", nil)
	reqBad.Header.Set("Last-Event-ID", "not-a-number")
	respBad, err := ts.Client().Do(reqBad)
	if err != nil {
		t.Fatalf("bad Last-Event-ID request failed: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad Last-Event-ID status = %d, want 400", respBad.StatusCode)
	}
}

func readSSEFrames(resp *http.Response) <-chan events.Event {
	out := make(chan events.Event, 16)
	go func() {
		defer close(out)
		scanner := bufio.NewScanner(resp.Body)
		var dataLine string
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				if dataLine != "" {
					var ev events.Event
					if err := json.Unmarshal([]byte(dataLine), &ev); err == nil {
						out <- ev
					}
					dataLine = ""
				}
				continue
			}
			if strings.HasPrefix(line, ":") {
				continue
			}
			if val, ok := strings.CutPrefix(line, "data:"); ok {
				dataLine = strings.TrimSpace(val)
			}
		}
	}()
	return out
}

func nextFrame(t *testing.T, ch <-chan events.Event) events.Event {
	t.Helper()
	select {
	case ev, ok := <-ch:
		if !ok {
			t.Fatal("SSE stream closed unexpectedly")
		}
		return ev
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE event")
		return events.Event{}
	}
}

func TestBusConcurrentSubscribeCancelPublishStress(t *testing.T) {
	bus := events.NewBus(nil, 256)
	var wg sync.WaitGroup

	// Concurrent publishers (more than subscriber buffer 256 to exercise slow-drop close path).
	for p := 0; p < 4; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 300; i++ {
				_, err := bus.Publish(t.Context(), events.Event{
					Type:    events.EventJobProgress,
					OwnerID: "u_stress",
				})
				if err != nil {
					t.Errorf("Publish failed: %v", err)
					return
				}
			}
		}()
	}

	// Fast canceling subscribers & slow unreading subscribers colliding with broadcast.
	for s := 0; s < 16; s++ {
		wg.Add(1)
		go func(slow bool) {
			defer wg.Done()
			for r := 0; r < 10; r++ {
				ch, cancel := bus.Subscribe(events.Filter{OwnerID: "u_stress"})
				if !slow {
					for i := 0; i < 4; i++ {
						select {
						case _, ok := <-ch:
							if !ok {
								i = 4
							}
						default:
						}
					}
				}
				cancel()
				cancel() // idempotent cancel must never double-close
			}
		}(s%2 == 0)
	}

	wg.Wait()
}
