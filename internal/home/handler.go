package home

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/sandbox"
)

// RegisterRoutes attaches §9.8 / §14 daemon-mediated Home API endpoints onto mux.
func RegisterRoutes(mux *http.ServeMux, svc *Service) {
	h := &handler{svc: svc}
	mux.HandleFunc("GET /v1/sandboxes/{id}/home/tree", h.getTree)
	mux.HandleFunc("GET /v1/sandboxes/{id}/home/files/{path...}", h.getFile)
	mux.HandleFunc("PUT /v1/sandboxes/{id}/home/files/{path...}", h.putFile)
	mux.HandleFunc("DELETE /v1/sandboxes/{id}/home/files/{path...}", h.deleteFile)
	mux.HandleFunc("POST /v1/sandboxes/{id}/home:move", h.move)
	mux.HandleFunc("GET /v1/sandboxes/{id}/home/events", h.events)
}

type handler struct {
	svc *Service
}

func (h *handler) getTree(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "home_unavailable", "home service is not configured", nil)
		return
	}
	q := r.URL.Query()
	limit := 0
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "limit must be a positive integer", nil)
			return
		}
		limit = v
	}
	maxDepth := 0
	if raw := strings.TrimSpace(q.Get("max_depth")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "max_depth must be a positive integer", nil)
			return
		}
		maxDepth = v
	}
	recursive := true
	if raw := strings.TrimSpace(q.Get("recursive")); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "recursive must be boolean", err.Error())
			return
		}
		recursive = b
	}

	resp, err := h.svc.ListTree(r.Context(), strings.TrimSpace(r.PathValue("id")), TreeOptions{
		Prefix:    q.Get("prefix"),
		Cursor:    strings.TrimSpace(q.Get("cursor")),
		Limit:     limit,
		MaxDepth:  maxDepth,
		Recursive: recursive,
	})
	if err != nil {
		writeHomeError(w, r, err, 0)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func (h *handler) getFile(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "home_unavailable", "home service is not configured", nil)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	relPath := r.PathValue("path")
	rf, notMod, err := h.svc.OpenRead(
		r.Context(),
		id,
		relPath,
		r.Header.Get("Range"),
		r.Header.Get("If-None-Match"),
	)
	if err != nil {
		var totalSize int64
		if rf != nil {
			totalSize = rf.TotalSize
		}
		writeHomeError(w, r, err, totalSize)
		return
	}
	if rf.File != nil {
		defer func() { _ = rf.File.Close() }()
	}

	w.Header().Set("ETag", rf.Meta.ETag)
	w.Header().Set("Accept-Ranges", "bytes")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if notMod {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	if rf.Length == 0 {
		w.Header().Set("Content-Length", "0")
		if rf.HasRange {
			w.WriteHeader(http.StatusPartialContent)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		return
	}
	w.Header().Add("Trailer", "X-Strata-File-Modified")

	if rf.HasRange {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", rf.Offset, rf.Offset+rf.Length-1, rf.TotalSize))
		w.WriteHeader(http.StatusPartialContent)
	} else {
		w.WriteHeader(http.StatusOK)
	}

	buf := make([]byte, copyBufSize)
	sr := io.NewSectionReader(rf.File, rf.Offset, rf.Length)
	nCopied, copyErr := io.CopyBuffer(w, io.LimitReader(sr, rf.Length), buf)
	if modifiedDuringRead(rf, nCopied) || copyErr != nil {
		w.Header().Set("X-Strata-File-Modified", "true")
	} else {
		w.Header().Set("X-Strata-File-Modified", "false")
	}
}

func (h *handler) putFile(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "home_unavailable", "home service is not configured", nil)
		return
	}
	if r.ContentLength > h.svc.maxFileBytes {
		api.WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "file upload exceeds maximum allowed size", map[string]int64{
			"limit_bytes": h.svc.maxFileBytes,
		})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, h.svc.maxFileBytes+1)

	rawMode := strings.TrimSpace(r.URL.Query().Get("mode"))
	if rawMode == "" {
		rawMode = strings.TrimSpace(r.Header.Get("X-Strata-Mode"))
	}
	mode, hasMode, err := ParseMode(rawMode)
	if err != nil {
		api.WriteError(w, r, http.StatusBadRequest, "invalid_mode", err.Error(), nil)
		return
	}

	mkdirs := true
	if raw := strings.TrimSpace(r.URL.Query().Get("mkdirs")); raw != "" {
		b, parseErr := strconv.ParseBool(raw)
		if parseErr != nil {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "mkdirs must be boolean", parseErr.Error())
			return
		}
		mkdirs = b
	}

	meta, err := h.svc.PutFile(r.Context(), strings.TrimSpace(r.PathValue("id")), r.PathValue("path"), r.Body, PutOptions{
		Mode:        mode,
		HasMode:     hasMode,
		IfMatch:     strings.TrimSpace(r.Header.Get("If-Match")),
		IfNoneMatch: strings.TrimSpace(r.Header.Get("If-None-Match")),
		Mkdirs:      mkdirs,
	})
	if err != nil {
		writeHomeError(w, r, err, 0)
		return
	}

	w.Header().Set("ETag", meta.ETag)
	status := http.StatusOK
	if meta.Created {
		status = http.StatusCreated
	}
	api.WriteJSON(w, status, meta)
}

func (h *handler) deleteFile(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "home_unavailable", "home service is not configured", nil)
		return
	}
	recursive := false
	if raw := strings.TrimSpace(r.URL.Query().Get("recursive")); raw != "" {
		b, err := strconv.ParseBool(raw)
		if err != nil {
			api.WriteError(w, r, http.StatusBadRequest, "invalid_query", "recursive must be boolean", err.Error())
			return
		}
		recursive = b
	}
	res, err := h.svc.Delete(r.Context(), strings.TrimSpace(r.PathValue("id")), r.PathValue("path"), recursive)
	if err != nil {
		writeHomeError(w, r, err, 0)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) move(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "home_unavailable", "home service is not configured", nil)
		return
	}
	var req MoveRequest
	if !api.DecodeJSON(w, r, &req) {
		return
	}
	res, err := h.svc.Move(r.Context(), strings.TrimSpace(r.PathValue("id")), req)
	if err != nil {
		writeHomeError(w, r, err, 0)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) events(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "home_unavailable", "home service is not configured", nil)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		api.WriteError(w, r, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support flushing", nil)
		return
	}

	ch, err := h.svc.WatchEvents(r.Context(), strings.TrimSpace(r.PathValue("id")))
	if err != nil {
		writeHomeError(w, r, err, 0)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			payload, mErr := json.Marshal(ev)
			if mErr != nil {
				return
			}
			if _, wErr := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, payload); wErr != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeHomeError(w http.ResponseWriter, r *http.Request, err error, totalSize int64) {
	switch {
	case errors.Is(err, sandbox.ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "sandbox_not_found", err.Error(), nil)
	case errors.Is(err, ErrHydrateRequired):
		api.WriteError(w, r, http.StatusConflict, "hydrate_required", err.Error(), nil)
	case errors.Is(err, ErrSandboxConflict), errors.Is(err, sandbox.ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "sandbox_conflict", err.Error(), nil)
	case errors.Is(err, ErrInvalidPath), errors.Is(err, sandbox.ErrInvalidSpec):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_path", err.Error(), nil)
	case errors.Is(err, ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "home_path_not_found", err.Error(), nil)
	case errors.Is(err, ErrIsDir), errors.Is(err, ErrNotEmpty), errors.Is(err, ErrConflict):
		api.WriteError(w, r, http.StatusConflict, "home_conflict", err.Error(), nil)
	case errors.Is(err, ErrPreconditionFailed):
		api.WriteError(w, r, http.StatusPreconditionFailed, "precondition_failed", err.Error(), nil)
	case errors.Is(err, ErrPayloadTooLarge):
		api.WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", err.Error(), nil)
	case errors.Is(err, ErrInvalidRange):
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", totalSize))
		api.WriteError(w, r, http.StatusRequestedRangeNotSatisfiable, "invalid_range", err.Error(), nil)
	case errors.Is(err, ErrUnsupportedType):
		api.WriteError(w, r, http.StatusUnsupportedMediaType, "unsupported_file_type", err.Error(), nil)
	case errors.Is(err, ErrQuotaExceeded):
		api.WriteError(w, r, http.StatusInsufficientStorage, "disk_quota_exceeded", err.Error(), nil)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		api.WriteError(w, r, http.StatusRequestTimeout, "request_timeout", err.Error(), nil)
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "home_error", err.Error(), nil)
	}
}
