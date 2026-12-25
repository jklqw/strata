package cgroup

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/jklqw/strata/internal/api"
)

// RegisterOOMRoutes mounts GET /v1/sandboxes/{id}/oom returning bounded OOM diagnostic history.
func RegisterOOMRoutes(mux *http.ServeMux, hist *OOMHistoryStore) {
	mux.HandleFunc("GET /v1/sandboxes/{id}/oom", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimSpace(r.PathValue("id"))
		if id == "" {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_request", "missing sandbox id", nil)
			return
		}
		limit := MaxOOMHistoryPerSandbox
		if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
			if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= MaxOOMHistoryPerSandbox {
				limit = n
			}
		}
		var list []OOMDiagnostic
		if hist != nil {
			var err error
			list, err = hist.List(r.Context(), id, limit)
			if err != nil {
				api.WriteError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
				return
			}
		}
		if list == nil {
			list = []OOMDiagnostic{}
		}
		api.WriteJSON(w, http.StatusOK, map[string]any{
			"sandbox_id": id,
			"events":     list,
		})
	})
}
