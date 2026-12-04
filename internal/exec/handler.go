package exec

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/sandbox"
)

// RegisterRoutes attaches POST /v1/sandboxes/{id}/exec to mux.
func RegisterRoutes(mux *http.ServeMux, svc *Service) {
	h := &handler{svc: svc}
	mux.HandleFunc("POST /v1/sandboxes/{id}/exec", h.exec)
}

type handler struct {
	svc *Service
}

func (h *handler) exec(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "exec_unavailable", "exec service is not configured", nil)
		return
	}

	id := strings.TrimSpace(r.PathValue("id"))
	var req Request
	if !api.DecodeJSON(w, r, &req) {
		return
	}

	prep, err := h.svc.Prepare(r.Context(), id, req)
	if err != nil {
		writeExecError(w, r, err)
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
	if fl, ok := w.(http.Flusher); ok {
		fl.Flush()
	}

	sink := NewStreamSink(w, sse, h.svc.maxOutputBytes)
	h.svc.Run(r.Context(), prep, sink)
}

func wantsSSE(r *http.Request) bool {
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "sse") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
}

func writeExecError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidRequest), errors.Is(err, sandbox.ErrInvalidSpec):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_spec", err.Error(), nil)
	case errors.Is(err, sandbox.ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "sandbox_not_found", err.Error(), nil)
	case errors.Is(err, sandbox.ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "sandbox_conflict", err.Error(), nil)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		api.WriteError(w, r, http.StatusRequestTimeout, "request_timeout", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "exec_error", err.Error(), nil)
	}
}
