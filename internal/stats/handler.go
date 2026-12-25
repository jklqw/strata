package stats

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/api"
)

const (
	// DefaultMaxSSEStreams bounds concurrent stats SSE streams globally.
	DefaultMaxSSEStreams = 64
	// DefaultMaxSSEPerSandbox bounds concurrent stats SSE streams for a single sandbox.
	DefaultMaxSSEPerSandbox = 8
	// DefaultHeartbeatInterval emits SSE comment heartbeats to keep proxies alive.
	DefaultHeartbeatInterval = 15 * time.Second
)

// Handler exposes REST and SSE endpoints for per-sandbox stats.
type Handler struct {
	collector        *Collector
	maxStreams       int
	maxPerSandbox    int
	heartbeat        time.Duration
	mu               sync.Mutex
	activeTotal      int
	activePerSandbox map[string]int
}

// NewHandler creates a stats HTTP handler.
func NewHandler(collector *Collector) *Handler {
	return &Handler{
		collector:        collector,
		maxStreams:       DefaultMaxSSEStreams,
		maxPerSandbox:    DefaultMaxSSEPerSandbox,
		heartbeat:        DefaultHeartbeatInterval,
		activePerSandbox: make(map[string]int),
	}
}

// Register mounts stats endpoints onto mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/stats", h.handleListStats)
	mux.HandleFunc("GET /v1/sandboxes/{id}/stats", h.handleGetStats)
	mux.HandleFunc("GET /v1/sandboxes/{id}/stats/stream", h.handleStreamStats)
}

func (h *Handler) handleListStats(w http.ResponseWriter, r *http.Request) {
	owner := strings.TrimSpace(r.URL.Query().Get("owner"))
	list := h.collector.LatestByOwner(owner)
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"owner":     owner,
		"sandboxes": list,
	})
}

func (h *Handler) handleGetStats(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", "missing sandbox id", nil)
		return
	}
	latest, ok := h.collector.Latest(id)
	resp := map[string]any{
		"sandbox_id": id,
	}
	if ok {
		resp["latest"] = latest
	} else {
		resp["latest"] = nil
	}
	if histParam := strings.TrimSpace(r.URL.Query().Get("history")); histParam != "" && histParam != "0" && histParam != "false" {
		limit := 0
		if n, err := strconv.Atoi(histParam); err == nil && n > 0 {
			limit = n
		}
		resp["history"] = h.collector.History(id, limit)
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func (h *Handler) tryAcquireStream(sandboxID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.activeTotal >= h.maxStreams || h.activePerSandbox[sandboxID] >= h.maxPerSandbox {
		return false
	}
	h.activeTotal++
	h.activePerSandbox[sandboxID]++
	return true
}

func (h *Handler) releaseStream(sandboxID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.activeTotal > 0 {
		h.activeTotal--
	}
	if n := h.activePerSandbox[sandboxID]; n <= 1 {
		delete(h.activePerSandbox, sandboxID)
	} else {
		h.activePerSandbox[sandboxID] = n - 1
	}
}

func (h *Handler) handleStreamStats(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", "missing sandbox id", nil)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "streaming unsupported", nil)
		return
	}
	if !h.tryAcquireStream(id) {
		api.WriteError(w, r, http.StatusTooManyRequests, "rate_limited", "too many active stats streams", nil)
		return
	}
	defer h.releaseStream(id)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if latest, hasLatest := h.collector.Latest(id); hasLatest {
		if b, err := json.Marshal(latest); err == nil {
			_, _ = fmt.Fprintf(w, "event: stats\ndata: %s\n\n", b)
			flusher.Flush()
		}
	}

	ch, unsub := h.collector.Subscribe(id, 8)
	defer unsub()

	hb := time.NewTicker(h.heartbeat)
	defer hb.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case s, open := <-ch:
			if !open {
				return
			}
			b, err := json.Marshal(s)
			if err != nil {
				continue
			}
			if _, wErr := fmt.Fprintf(w, "event: stats\ndata: %s\n\n", b); wErr != nil {
				return
			}
			flusher.Flush()
		case <-hb.C:
			if _, wErr := fmt.Fprint(w, ": heartbeat\n\n"); wErr != nil {
				return
			}
			flusher.Flush()
		}
	}
}
