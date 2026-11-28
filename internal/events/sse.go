package events

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/api"
)

// DefaultKeepaliveInterval is the SSE heartbeat comment cadence.
const DefaultKeepaliveInterval = 15 * time.Second

// SSEHandler serves GET /v1/events with Last-Event-ID resumption and filtering.
type SSEHandler struct {
	bus               *Bus
	keepaliveInterval time.Duration
}

// NewSSEHandler constructs an SSE HTTP handler for bus.
func NewSSEHandler(bus *Bus) *SSEHandler {
	return &SSEHandler{
		bus:               bus,
		keepaliveInterval: DefaultKeepaliveInterval,
	}
}

// WithKeepalive overrides the heartbeat interval (primarily for tests).
func (h *SSEHandler) WithKeepalive(d time.Duration) *SSEHandler {
	if d > 0 {
		h.keepaliveInterval = d
	}
	return h
}

// ServeHTTP streams matching historical (if Last-Event-ID/after is set) and live events via SSE.
func (h *SSEHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.bus == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "events_unavailable", "event bus not initialized", nil)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		api.WriteError(w, r, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support flushing", nil)
		return
	}

	afterSeq, err := parseAfterSeq(r)
	if err != nil {
		api.WriteError(w, r, http.StatusBadRequest, "invalid_argument", err.Error(), nil)
		return
	}

	filter := Filter{
		OwnerID:    strings.TrimSpace(r.URL.Query().Get("owner")),
		SandboxID:  strings.TrimSpace(r.URL.Query().Get("sandbox_id")),
		TypePrefix: strings.TrimSpace(r.URL.Query().Get("type")),
	}

	// Subscribe BEFORE replaying history so no events are missed between replay and live stream.
	ch, cancel := h.bus.Subscribe(filter)
	defer cancel()

	var replayed []Event
	if afterSeq >= 0 {
		replayed, err = h.bus.ListSince(r.Context(), afterSeq, filter)
		if err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "failed loading persisted events", err.Error())
			return
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	var lastSentSeq int64
	if afterSeq > 0 {
		lastSentSeq = afterSeq
	}
	for _, ev := range replayed {
		if err := writeSSEEvent(w, ev); err != nil {
			return
		}
		if ev.Seq > lastSentSeq {
			lastSentSeq = ev.Seq
		}
	}
	flusher.Flush()

	ticker := time.NewTicker(h.keepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			if ev.Seq <= lastSentSeq {
				continue
			}
			if err := writeSSEEvent(w, ev); err != nil {
				return
			}
			lastSentSeq = ev.Seq
			flusher.Flush()
		}
	}
}

func parseAfterSeq(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("after"))
	}
	if raw == "" {
		// -1 indicates live-only stream (no replay requested).
		return -1, nil
	}
	seq, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seq < 0 {
		return 0, fmt.Errorf("invalid Last-Event-ID %q: must be a non-negative integer", raw)
	}
	return seq, nil
}

func writeSSEEvent(w http.ResponseWriter, ev Event) error {
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.Type, data)
	return err
}
