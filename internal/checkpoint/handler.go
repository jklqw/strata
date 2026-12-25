package checkpoint

import (
	"errors"
	"net/http"
	"strconv"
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

// RestoreActionHandler handles POST /v1/sandboxes/{id}/checkpoints/{cid}:restore.
type RestoreActionHandler func(w http.ResponseWriter, r *http.Request, sandboxID, checkpointID string)

// HandlerOptions configures checkpoint HTTP endpoints.
type HandlerOptions struct {
	Service        *Service
	RestoreHandler RestoreActionHandler
}

// RegisterRoutes mounts checkpoint HTTP endpoints onto mux.
func RegisterRoutes(mux *http.ServeMux, opts HandlerOptions) {
	h := &handler{
		svc:     opts.Service,
		restore: opts.RestoreHandler,
	}
	mux.HandleFunc("POST /v1/sandboxes/{id}/checkpoints", h.create)
	mux.HandleFunc("GET /v1/sandboxes/{id}/checkpoints", h.list)
	mux.HandleFunc("POST /v1/sandboxes/{id}/checkpoints:prune", h.prune)
	mux.HandleFunc("GET /v1/sandboxes/{id}/checkpoints/{cid}", h.get)
	mux.HandleFunc("DELETE /v1/sandboxes/{id}/checkpoints/{cid}", h.delete)
	mux.HandleFunc("POST /v1/sandboxes/{id}/checkpoints/{action}", h.postAction)
}

type handler struct {
	svc     *Service
	restore RestoreActionHandler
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

func (h *handler) postAction(w http.ResponseWriter, r *http.Request) {
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	raw := strings.TrimSpace(r.PathValue("action"))
	cid, action, ok := strings.Cut(raw, ":")
	if !ok || cid == "" || strings.Contains(cid, "/") {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "checkpoint action not found", nil)
		return
	}
	switch action {
	case "restore":
		if h.restore == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "restore_unavailable", "restore service is not configured", nil)
			return
		}
		h.restore(w, r, sandboxID, cid)
	case "pin", "unpin":
		if h.svc == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "checkpoint_unavailable", "checkpoint service is not configured", nil)
			return
		}
		cp, err := h.svc.SetPinned(r.Context(), sandboxID, cid, action == "pin")
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		api.WriteJSON(w, http.StatusOK, cp)
	case "label":
		if h.svc == nil {
			api.WriteError(w, r, http.StatusServiceUnavailable, "checkpoint_unavailable", "checkpoint service is not configured", nil)
			return
		}
		var req LabelRequest
		if !api.DecodeJSON(w, r, &req) {
			return
		}
		cp, err := h.svc.SetLabel(r.Context(), sandboxID, cid, req.Label)
		if err != nil {
			writeServiceError(w, r, err)
			return
		}
		api.WriteJSON(w, http.StatusOK, cp)
	default:
		api.WriteError(w, r, http.StatusNotFound, "not_found", "unsupported checkpoint action", nil)
	}
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "checkpoint_unavailable", "checkpoint service is not configured", nil)
		return
	}
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	cid := strings.TrimSpace(r.PathValue("cid"))
	var force bool
	if raw := strings.TrimSpace(r.URL.Query().Get("force")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "force query parameter must be boolean", err.Error())
			return
		}
		force = parsed
	}
	actor := strings.TrimSpace(r.URL.Query().Get("actor"))
	if err := h.svc.DeleteCheckpoint(r.Context(), sandboxID, cid, DeleteOptions{
		Force:  force,
		Actor:  actor,
		Reason: "manual",
	}); err != nil {
		writeServiceError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, DeleteResult{
		Deleted:      true,
		CheckpointID: cid,
	})
}

func (h *handler) prune(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "checkpoint_unavailable", "checkpoint service is not configured", nil)
		return
	}
	sandboxID := strings.TrimSpace(r.PathValue("id"))
	res, err := h.svc.Prune(r.Context(), sandboxID)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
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
