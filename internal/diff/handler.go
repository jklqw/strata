package diff

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/api"
)

// RegisterRoutes mounts GET /v1/sandboxes/{id}/diff onto mux.
func RegisterRoutes(mux *http.ServeMux, svc *Service) {
	h := &handler{svc: svc}
	mux.HandleFunc("GET /v1/sandboxes/{id}/diff", h.diff)
}

type handler struct {
	svc *Service
}

func (h *handler) diff(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "diff_unavailable", "diff service is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	q := r.URL.Query()

	req := Request{
		Kind:        q.Get("kind"),
		Against:     q.Get("against"),
		To:          q.Get("to"),
		Prefix:      q.Get("prefix"),
		Change:      q.Get("change"),
		Cursor:      strings.TrimSpace(q.Get("cursor")),
		ForceRehash: strings.EqualFold(strings.TrimSpace(q.Get("force_rehash")), "true"),
	}
	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		v, err := strconv.Atoi(rawLimit)
		if err != nil {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "limit must be an integer", nil)
			return
		}
		req.Limit = v
		req.HasLimit = true
	}
	if rawTimeout := strings.TrimSpace(q.Get("timeout_s")); rawTimeout != "" {
		sec, err := strconv.Atoi(rawTimeout)
		if err != nil || sec <= 0 || sec > 300 {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "timeout_s must be an integer in 1..300", nil)
			return
		}
		req.Timeout = time.Duration(sec) * time.Second
	}

	resp, err := h.svc.Diff(r.Context(), id, req)
	if err != nil {
		writeDiffError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func writeDiffError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrInvalidRequest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_request", err.Error(), nil)
	case errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", err.Error(), nil)
	case errors.Is(err, ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "diff_conflict", err.Error(), nil)
	case errors.Is(err, ErrUnavailable):
		api.WriteError(w, r, http.StatusServiceUnavailable, "diff_unavailable", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "diff_error", err.Error(), nil)
	}
}
