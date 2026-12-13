package checkpoint

import (
	"errors"
	"net/http"
	"strings"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/jobs"
)

// ListResponse wraps GET /v1/sandboxes/{id}/checkpoints output.
type ListResponse struct {
	Checkpoints []Checkpoint `json:"checkpoints"`
}

// JobResponse wraps HTTP 202 Accepted job creation responses.
type JobResponse struct {
	JobID string   `json:"job_id"`
	Job   jobs.Job `json:"job"`
}

// HandlerOptions configures checkpoint HTTP endpoints.
type HandlerOptions struct {
	Service *Service
}

// RegisterRoutes mounts checkpoint HTTP endpoints onto mux.
func RegisterRoutes(mux *http.ServeMux, opts HandlerOptions) {
	h := &handler{
		svc: opts.Service,
	}
	mux.HandleFunc("POST /v1/sandboxes/{id}/checkpoints", h.create)
	mux.HandleFunc("GET /v1/sandboxes/{id}/checkpoints", h.list)
	mux.HandleFunc("GET /v1/sandboxes/{id}/checkpoints/{cid}", h.get)
}

type handler struct {
	svc *Service
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "checkpoint_unavailable", "checkpoint service is not configured", nil)
		return
	}
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	var req CreateRequest
	if !api.DecodeJSON(w, r, &req) {
		return
	}
	idemKey := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	job, err := h.svc.CreateAsync(r.Context(), sandboxID, req, idemKey)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusAccepted, JobResponse{
		JobID: job.ID,
		Job:   job,
	})
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "checkpoint_unavailable", "checkpoint service is not configured", nil)
		return
	}
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	scope := strings.TrimSpace(r.URL.Query().Get("scope"))
	items, err := h.svc.List(r.Context(), sandboxID, scope)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, ListResponse{Checkpoints: items})
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "checkpoint_unavailable", "checkpoint service is not configured", nil)
		return
	}
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	cid := strings.TrimSpace(r.PathValue("cid"))
	cp, err := h.svc.Get(r.Context(), sandboxID, cid)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cp)
}

func writeServiceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	case errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
	case errors.Is(err, ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "conflict", err.Error(), nil)
	case errors.Is(err, ErrQuotaExceeded):
		api.WriteError(w, r, http.StatusInsufficientStorage, "quota_exceeded", err.Error(), nil)
	case errors.Is(err, ErrUnavailable):
		api.WriteError(w, r, http.StatusServiceUnavailable, "checkpoint_unavailable", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal checkpoint error", nil)
	}
}
