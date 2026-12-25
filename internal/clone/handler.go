package clone

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/jobs"
)

// JobAcceptedResponse matches the HTTP 202 response envelope for async clone operations.
type JobAcceptedResponse struct {
	JobID string   `json:"job_id"`
	Job   jobs.Job `json:"job"`
}

// HandleAction handles POST /v1/sandboxes/{id}:clone.
func (s *Service) HandleAction(w http.ResponseWriter, r *http.Request, sandboxID string) {
	if s == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "clone_unavailable", "clone service is not configured", nil)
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
		JobID: job.ID,
		Job:   job,
	})
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
	case errors.Is(err, ErrCrossOwnerClone):
		api.WriteError(w, r, http.StatusForbidden, "cross_owner_clone_forbidden", err.Error(), nil)
	case errors.Is(err, ErrCapacityExceeded):
		api.WriteError(w, r, http.StatusConflict, "capacity_exceeded", err.Error(), nil)
	case errors.Is(err, ErrCheckpointMissing):
		api.WriteError(w, r, http.StatusConflict, "checkpoint_missing", err.Error(), nil)
	case errors.Is(err, ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
	case errors.Is(err, ErrInvalidRequest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		api.WriteError(w, r, http.StatusRequestTimeout, "request_timeout", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "clone_error", err.Error(), nil)
	}
}
