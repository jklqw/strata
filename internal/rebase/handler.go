package rebase

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/jobs"
)

// JobAcceptedResponse matches HTTP 202 Accepted async job responses.
type JobAcceptedResponse struct {
	JobID        string   `json:"job_id"`
	Job          jobs.Job `json:"job"`
	Experimental bool     `json:"experimental"`
}

// HandleAction handles POST /v1/sandboxes/{id}:rebase.
func (s *Service) HandleAction(w http.ResponseWriter, r *http.Request, sandboxID string) {
	if s == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "rebase_unavailable", "rebase service is not configured", nil)
		return
	}
	var req Request
	if !api.DecodeJSON(w, r, &req) {
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	job, err := s.Submit(r.Context(), sandboxID, req, idemKey)
	if err != nil {
		writeError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusAccepted, JobAcceptedResponse{
		JobID:        job.ID,
		Job:          job,
		Experimental: true,
	})
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrFeatureDisabled):
		api.WriteError(w, r, http.StatusForbidden, "experimental_rebase_disabled", err.Error(), nil)
	case errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
	case errors.Is(err, ErrCrossOwner):
		api.WriteError(w, r, http.StatusForbidden, "cross_owner_rebase_forbidden", err.Error(), nil)
	case errors.Is(err, ErrCapacityExceeded):
		api.WriteError(w, r, http.StatusConflict, "capacity_exceeded", err.Error(), nil)
	case errors.Is(err, ErrCheckpointMissing):
		api.WriteError(w, r, http.StatusConflict, "checkpoint_missing", err.Error(), nil)
	case errors.Is(err, ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
	case errors.Is(err, ErrInvalidRequest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "rebase_error", err.Error(), nil)
	}
}
