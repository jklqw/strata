package sandbox

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/jklqw/strata/internal/api"
)

// LifecycleHandler dispatches sandbox lifecycle actions (start, stop, etc.) registered by S033+.
type LifecycleHandler func(w http.ResponseWriter, r *http.Request, sandboxID, action string)

// ListResponse wraps GET /v1/sandboxes output.
type ListResponse struct {
	Sandboxes []*Sandbox `json:"sandboxes"`
}

// HandlerOptions configures sandbox HTTP endpoints.
type HandlerOptions struct {
	Manager          *Manager
	LifecycleHandler LifecycleHandler
}

// RegisterRoutes mounts /v1/sandboxes CRUD routes (and optional colon lifecycle actions) onto mux.
func RegisterRoutes(mux *http.ServeMux, opts HandlerOptions) {
	h := &handler{
		mgr:       opts.Manager,
		lifecycle: opts.LifecycleHandler,
	}
	mux.HandleFunc("POST /v1/sandboxes", h.create)
	mux.HandleFunc("GET /v1/sandboxes", h.list)
	mux.HandleFunc("GET /v1/sandboxes/{id}", h.get)
	mux.HandleFunc("PATCH /v1/sandboxes/{id}", h.patch)
	mux.HandleFunc("DELETE /v1/sandboxes/{id}", h.delete)
	mux.HandleFunc("POST /v1/sandboxes/", h.postAction)
}

type handler struct {
	mgr       *Manager
	lifecycle LifecycleHandler
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	if h.mgr == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "sandbox_unavailable", "sandbox manager is not configured", nil)
		return
	}
	var req CreateRequest
	if !api.DecodeJSON(w, r, &req) {
		return
	}
	sb, err := h.mgr.Create(r.Context(), req)
	if err != nil {
		writeManagerError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, sb)
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) {
	if h.mgr == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "sandbox_unavailable", "sandbox manager is not configured", nil)
		return
	}
	owner := strings.TrimSpace(r.URL.Query().Get("owner"))
	list, err := h.mgr.List(r.Context(), ListFilter{OwnerID: owner})
	if err != nil {
		writeManagerError(w, r, err)
		return
	}
	if list == nil {
		list = []*Sandbox{}
	}
	api.WriteJSON(w, http.StatusOK, ListResponse{Sandboxes: list})
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	if h.mgr == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "sandbox_unavailable", "sandbox manager is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	sb, err := h.mgr.Get(r.Context(), id)
	if err != nil {
		writeManagerError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, sb)
}

func (h *handler) patch(w http.ResponseWriter, r *http.Request) {
	if h.mgr == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "sandbox_unavailable", "sandbox manager is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	var req UpdateRequest
	if !api.DecodeJSON(w, r, &req) {
		return
	}
	sb, err := h.mgr.Update(r.Context(), id, req)
	if err != nil {
		writeManagerError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, sb)
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) {
	if h.mgr == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "sandbox_unavailable", "sandbox manager is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	purge := false
	if raw := strings.TrimSpace(r.URL.Query().Get("purge")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "purge query parameter must be boolean", err.Error())
			return
		}
		purge = parsed
	}
	sb, err := h.mgr.Delete(r.Context(), id, purge)
	if err != nil {
		writeManagerError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, sb)
}

func (h *handler) postAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/sandboxes/")
	id, action, hasColon := strings.Cut(rest, ":")
	if !hasColon || strings.Contains(id, "/") || strings.Contains(action, "/") || id == "" || action == "" {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "endpoint not found", map[string]string{
			"method": r.Method,
			"path":   r.URL.Path,
		})
		return
	}
	if h.lifecycle == nil {
		api.WriteError(w, r, http.StatusNotImplemented, "not_implemented", "sandbox lifecycle action not yet wired", map[string]string{
			"action": action,
		})
		return
	}
	h.lifecycle(w, r, id, action)
}

func writeManagerError(w http.ResponseWriter, r *http.Request, err error) {
	var capErr interface{ CapacityDetails() (string, any) }
	if errors.As(err, &capErr) {
		code, details := capErr.CapacityDetails()
		api.WriteError(w, r, http.StatusConflict, code, err.Error(), details)
		return
	}
	switch {
	case errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "sandbox_not_found", err.Error(), nil)
	case errors.Is(err, ErrAlreadyExists):
		api.WriteError(w, r, http.StatusConflict, "sandbox_already_exists", err.Error(), nil)
	case errors.Is(err, ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "sandbox_conflict", err.Error(), nil)
	case errors.Is(err, ErrImmutableField):
		api.WriteError(w, r, http.StatusBadRequest, "immutable_field", err.Error(), nil)
	case errors.Is(err, ErrLimitExceeded):
		api.WriteError(w, r, http.StatusBadRequest, "limit_exceeded", err.Error(), nil)
	case errors.Is(err, ErrInvalidSpec):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_spec", err.Error(), nil)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		api.WriteError(w, r, http.StatusRequestTimeout, "request_timeout", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "sandbox_error", err.Error(), nil)
	}
}
