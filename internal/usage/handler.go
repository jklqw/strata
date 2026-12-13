package usage

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jklqw/strata/internal/api"
)

// HandlerOptions configures usage HTTP endpoints.
type HandlerOptions struct {
	Service *Service
}

// RegisterRoutes mounts GET /v1/owners/{owner}/usage and GET /v1/sandboxes/{id}/usage onto mux.
func RegisterRoutes(mux *http.ServeMux, opts HandlerOptions) {
	h := &handler{svc: opts.Service}
	mux.HandleFunc("GET /v1/owners/{owner}/usage", h.ownerUsage)
	mux.HandleFunc("GET /v1/sandboxes/{id}/usage", h.sandboxUsage)
}

type handler struct {
	svc *Service
}

func (h *handler) ownerUsage(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "usage_unavailable", "usage service is not configured", nil)
		return
	}
	owner := strings.TrimSpace(r.PathValue("owner"))
	out, err := h.svc.Owner(r.Context(), owner)
	if err != nil {
		writeUsageError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, out)
}

func (h *handler) sandboxUsage(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "usage_unavailable", "usage service is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	out, err := h.svc.Sandbox(r.Context(), id)
	if err != nil {
		writeUsageError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, out)
}

func writeUsageError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	case errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "usage_error", err.Error(), nil)
	}
}
