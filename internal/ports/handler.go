package ports

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/sandbox"
)

// RegisterRoutes mounts GET /v1/sandboxes/{id}/ports and GET /v1/sandboxes/{id}/ports/{port}/tunnel onto mux.
func RegisterRoutes(mux *http.ServeMux, svc *Service) {
	h := &handler{svc: svc}
	mux.HandleFunc("GET /v1/sandboxes/{id}/ports", h.list)
	mux.HandleFunc("GET /v1/sandboxes/{id}/ports/{port}/tunnel", h.tunnel)
}

type handler struct {
	svc *Service
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "ports_unavailable", "ports service is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	list, err := h.svc.Discover(r.Context(), id)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, ListResponse{
		SandboxID: id,
		Ports:     list,
	})
}

func (h *handler) tunnel(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "ports_unavailable", "ports service is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	portRaw := strings.TrimSpace(r.PathValue("port"))

	var customIdle time.Duration
	if rawIdle := strings.TrimSpace(r.URL.Query().Get("idle_timeout")); rawIdle != "" {
		parsed, pErr := time.ParseDuration(rawIdle)
		if pErr != nil || parsed <= 0 {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "idle_timeout must be a positive Go duration", nil)
			return
		}
		customIdle = parsed
	}

	if err := h.svc.ServeTunnel(w, r, id, portRaw, customIdle); err != nil {
		writeServiceError(w, r, err)
		return
	}
}

func writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sandbox.ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "sandbox_not_found", err.Error(), nil)
	case errors.Is(err, sandbox.ErrInvalidSpec), errors.Is(err, ErrInvalidPort), errors.Is(err, ErrForbiddenTarget):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_tunnel_request", err.Error(), nil)
	case errors.Is(err, ErrSandboxNotRunning), errors.Is(err, sandbox.ErrConflict), errors.Is(err, ErrNoSandboxIP):
		api.WriteError(w, r, http.StatusConflict, "sandbox_conflict", err.Error(), nil)
	case errors.Is(err, ErrTooManyTunnels):
		api.WriteError(w, r, http.StatusTooManyRequests, "too_many_tunnels", err.Error(), nil)
	case errors.Is(err, ErrDialFailed):
		api.WriteError(w, r, http.StatusBadGateway, "tunnel_dial_failed", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "ports_error", err.Error(), nil)
	}
}
