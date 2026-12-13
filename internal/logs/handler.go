package logs

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/sandbox"
)

// RegisterRoutes mounts GET /v1/sandboxes/{id}/logs onto mux.
func RegisterRoutes(mux *http.ServeMux, svc *Service) {
	if mux == nil {
		return
	}
	mux.HandleFunc("GET /v1/sandboxes/{id}/logs", svc.handleGetLogs)
}

func (s *Service) handleGetLogs(w http.ResponseWriter, r *http.Request) {
	if s == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "logs_unavailable", "logs service is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	q, err := parseQueryOptions(r)
	if err != nil {
		api.WriteError(w, r, http.StatusBadRequest, "invalid_query", err.Error(), nil)
		return
	}

	if !q.Follow {
		resp, qErr := s.Query(r.Context(), id, q)
		if qErr != nil {
			writeLogsError(w, r, qErr)
			return
		}
		api.WriteJSON(w, http.StatusOK, resp)
		return
	}

	if _, err := s.sandboxes.Get(r.Context(), id); err != nil {
		writeLogsError(w, r, err)
		return
	}

	sse := wantsSSE(r)
	if sse {
		w.Header().Set("Content-Type", "text/event-stream")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson")
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	if fl != nil {
		fl.Flush()
	}

	_ = s.Follow(r.Context(), id, q, func(ent LogEntry) error {
		b, mErr := json.Marshal(ent)
		if mErr != nil {
			return mErr
		}
		var writeErr error
		if sse {
			_, writeErr = fmt.Fprintf(w, "event: log\ndata: %s\n\n", b)
		} else {
			_, writeErr = w.Write(append(b, '\n'))
		}
		if writeErr != nil {
			return writeErr
		}
		if fl != nil {
			fl.Flush()
		}
		return nil
	})
}

func parseQueryOptions(r *http.Request) (QueryOptions, error) {
	var q QueryOptions
	params := r.URL.Query()

	if rawTail := strings.TrimSpace(params.Get("tail")); rawTail != "" {
		v, err := strconv.Atoi(rawTail)
		if err != nil || v < 0 || v > MaxTailLines {
			return q, fmt.Errorf("%w: tail must be between 0 and %d", ErrInvalidQuery, MaxTailLines)
		}
		q.HasTail = true
		q.Tail = v
	}

	if rawSince := strings.TrimSpace(params.Get("since")); rawSince != "" {
		if d, err := time.ParseDuration(rawSince); err == nil {
			if d < 0 {
				return q, fmt.Errorf("%w: since duration must be non-negative", ErrInvalidQuery)
			}
			q.HasSince = true
			q.Since = time.Now().UTC().Add(-d)
		} else if ts, err := time.Parse(time.RFC3339Nano, rawSince); err == nil {
			q.HasSince = true
			q.Since = ts.UTC()
		} else {
			return q, fmt.Errorf("%w: since must be RFC3339 timestamp or positive Go duration", ErrInvalidQuery)
		}
	}

	if rawFollow := strings.TrimSpace(params.Get("follow")); rawFollow != "" {
		b, err := strconv.ParseBool(rawFollow)
		if err != nil {
			return q, fmt.Errorf("%w: follow must be true or false", ErrInvalidQuery)
		}
		q.Follow = b
	}

	return q, nil
}

func wantsSSE(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "sse") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
}

func writeLogsError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sandbox.ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "sandbox_not_found", err.Error(), nil)
	case errors.Is(err, sandbox.ErrInvalidSpec), errors.Is(err, ErrInvalidQuery):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "logs_error", err.Error(), nil)
	}
}
