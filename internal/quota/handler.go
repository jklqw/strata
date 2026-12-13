package quota

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/sandbox"
)

// RegisterRoutes mounts GET /v1/sandboxes/{id}/quota onto mux.
func RegisterRoutes(mux *http.ServeMux, mgr *Manager) {
	mux.HandleFunc("GET /v1/sandboxes/{id}/quota", func(w http.ResponseWriter, r *http.Request) {
		if mgr == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "quota_unavailable", "quota manager is not configured", nil)
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if err := sandbox.ValidateID(id); err != nil {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_sandbox_id", err.Error(), nil)
			return
		}
		u, err := mgr.Usage(r.Context(), id)
		if err != nil {
			switch {
			case errors.Is(err, sandbox.ErrNotFound), errors.Is(err, ErrNotFound):
				api.WriteError(w, r, http.StatusNotFound, "sandbox_not_found", err.Error(), nil)
			case errors.Is(err, ErrUnsupported):
				api.WriteError(w, r, http.StatusNotImplemented, "quota_unsupported", err.Error(), nil)
			default:
				api.WriteError(w, r, http.StatusInternalServerError, "quota_error", err.Error(), nil)
			}
			return
		}
		api.WriteJSON(w, http.StatusOK, u)
	})
}
