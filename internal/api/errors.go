package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/jklqw/strata/internal/log"
)

// ErrorResponse is the canonical JSON error envelope returned by all Strata endpoints (§14).
type ErrorResponse struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Details   any    `json:"details,omitempty"`
	RequestID string `json:"request_id"`
}

// HealthResponse is returned by GET /healthz and GET /readyz.
type HealthResponse struct {
	Status string `json:"status"`
}

// WriteJSON encodes payload with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// WriteError emits a canonical JSON ErrorResponse preserving request_id from r.Context().
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, message string, details any) {
	reqID := ""
	if r != nil {
		reqID = log.RequestID(r.Context())
	}
	WriteJSON(w, status, ErrorResponse{
		Code:      code,
		Message:   message,
		Details:   details,
		RequestID: reqID,
	})
}

// DecodeJSON decodes a size-capped JSON body into dst, translating oversized payloads
// into an HTTP 413 error and malformed bodies into HTTP 400.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size", map[string]int64{
				"limit_bytes": maxErr.Limit,
			})
			return false
		}
		WriteError(w, r, http.StatusBadRequest, "invalid_json", "malformed JSON request body", err.Error())
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		WriteError(w, r, http.StatusBadRequest, "invalid_json", "unexpected trailing JSON data", nil)
		return false
	}
	return true
}
