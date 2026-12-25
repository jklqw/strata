package restore

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/checkpoint"
)

// HandleAction handles POST /v1/sandboxes/{id}/checkpoints/{cid}:restore.
func (s *Service) HandleAction(w http.ResponseWriter, r *http.Request, sandboxID, checkpointID string) {
	if s == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "restore_unavailable", "restore service is not configured", nil)
		return
	}
	var req Request
	if r.ContentLength != 0 {
		if !api.DecodeJSON(w, r, &req) {
			return
		}
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	job, err := s.RestoreAsync(r.Context(), sandboxID, checkpointID, req, idemKey)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusAccepted, checkpoint.JobResponse{
		JobID: job.ID,
		Job:   job,
	})
}

func writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	case errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
	case errors.Is(err, ErrRollbackDetected):
		api.WriteError(w, r, http.StatusConflict, "rollback_detected", err.Error(), nil)
	case errors.Is(err, ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
	case errors.Is(err, ErrCorrupt):
		// Intentionally omit root-cause oracle details (wrong key vs owner vs sandbox vs tag).
		api.WriteError(w, r, http.StatusUnprocessableEntity, "checkpoint_corrupt", ErrCorrupt.Error(), nil)
	case errors.Is(err, ErrQuotaExceeded):
		api.WriteError(w, r, http.StatusInsufficientStorage, "quota_exceeded", err.Error(), nil)
	case errors.Is(err, ErrUnavailable):
		api.WriteError(w, r, http.StatusServiceUnavailable, "restore_unavailable", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", err.Error(), nil)
	}
}
