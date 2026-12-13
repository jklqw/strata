package jobs

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jklqw/strata/internal/api"
)

// RegisterRoutes mounts GET /v1/jobs/{id} and POST /v1/jobs/{id}:cancel onto mux.
func RegisterRoutes(mux *http.ServeMux, runner *Runner) {
	mux.HandleFunc("GET /v1/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		if runner == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "jobs_unavailable", "job runner is not configured", nil)
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		if id == "" {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_job_id", "job id must not be empty", nil)
			return
		}
		job, err := runner.Get(r.Context(), id)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				api.WriteError(w, r, http.StatusNotFound, "job_not_found", "job not found", map[string]string{"id": id})
				return
			}
			api.WriteError(w, r, http.StatusInternalServerError, "job_lookup_failed", "failed to query job", err.Error())
			return
		}
		api.WriteJSON(w, http.StatusOK, job)
	})

	mux.HandleFunc("POST /v1/jobs/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/jobs/")
		id, ok := strings.CutSuffix(rest, ":cancel")
		if !ok || strings.Contains(id, "/") || strings.TrimSpace(id) == "" {
			api.WriteError(w, r, http.StatusNotFound, "not_found", "unsupported jobs action path", nil)
			return
		}
		if runner == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "jobs_unavailable", "job runner is not configured", nil)
			return
		}
		job, err := runner.Cancel(r.Context(), id)
		if err != nil {
			switch {
			case errors.Is(err, ErrNotFound):
				api.WriteError(w, r, http.StatusNotFound, "job_not_found", "job not found", map[string]string{"id": id})
			case errors.Is(err, ErrAlreadyFinished):
				api.WriteError(w, r, http.StatusConflict, "job_already_finished", "job already finished and cannot be canceled", map[string]any{
					"id":     job.ID,
					"status": job.Status,
				})
			default:
				api.WriteError(w, r, http.StatusInternalServerError, "job_cancel_failed", "failed to cancel job", err.Error())
			}
			return
		}
		api.WriteJSON(w, http.StatusOK, job)
	})
}
