package gc

import (
	"errors"
	"net/http"

	"github.com/jklqw/strata/internal/api"
)

// HandlerOptions configures GC HTTP endpoints.
type HandlerOptions struct {
	Service *Service
}

// RegisterRoutes mounts POST /v1/gc onto mux.
func RegisterRoutes(mux *http.ServeMux, opts HandlerOptions) {
	h := &handler{svc: opts.Service}
	mux.HandleFunc("POST /v1/gc", h.run)
}

type handler struct {
	svc *Service
}

func (h *handler) run(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "gc_unavailable", "gc service is not configured", nil)
		return
	}
	var req RunRequest
	if r.ContentLength != 0 {
		if !api.DecodeJSON(w, r, &req) {
			return
		}
	}
	rep, err := h.svc.Run(r.Context(), req)
	if err != nil {
		switch {
		case errors.Is(err, ErrInvalidRequest):
			api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
		case errors.Is(err, ErrSanityBrake), errors.Is(err, ErrAborted):
			api.WriteError(w, r, http.StatusConflict, "gc_aborted", err.Error(), rep)
		default:
			api.WriteError(w, r, http.StatusInternalServerError, "gc_failed", err.Error(), nil)
		}
		return
	}
	api.WriteJSON(w, http.StatusOK, rep)
}
