package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/log"
)

// AuditEntry captures metadata for a state-mutating /v1/ HTTP call (§13.2(9)).
// Request bodies, Authorization headers, env secrets, and key material are NEVER included.
type AuditEntry struct {
	Timestamp  time.Time
	Actor      string
	Method     string
	Path       string
	Action     string
	SandboxID  string
	OwnerID    string
	StatusCode int
	RequestID  string
}

// AuditLogger persists append-only API audit entries.
type AuditLogger interface {
	RecordAPI(ctx context.Context, entry AuditEntry) error
}

func (s *Server) auditMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.auditLogger == nil || !isMutatingMethod(r.Method) || !strings.HasPrefix(r.URL.Path, "/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		entry := AuditEntry{
			Timestamp:  time.Now().UTC(),
			Actor:      ActorKey(r),
			Method:     r.Method,
			Path:       r.URL.Path,
			Action:     "api." + r.Method,
			SandboxID:  extractSandboxID(r.URL.Path),
			OwnerID:    r.URL.Query().Get("owner"),
			StatusCode: rec.status,
			RequestID:  log.RequestID(r.Context()),
		}
		// Never let audit errors hide the HTTP response, and avoid failing on canceled client ctx.
		aCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
		_ = s.auditLogger.RecordAPI(aCtx, entry)
		cancel()
	})
}

func extractSandboxID(urlPath string) string {
	const prefix = "/v1/sandboxes/"
	if !strings.HasPrefix(urlPath, prefix) {
		return ""
	}
	rest := strings.TrimPrefix(urlPath, prefix)
	if rest == "" {
		return ""
	}
	seg := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		seg = rest[:i]
	}
	if i := strings.IndexByte(seg, ':'); i >= 0 {
		seg = seg[:i]
	}
	return seg
}
