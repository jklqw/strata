package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/log"
)

// ReadyCheck is a callback evaluated by GET /readyz.
type ReadyCheck func(ctx context.Context) error

// ServerOptions configures an API Server instance.
type ServerOptions struct {
	Config          *config.Config
	Logger          *slog.Logger
	ReadyCheck      ReadyCheck
	AuditLogger     AuditLogger
	UnixGIDOverride *uint32
}

// Server serves the Strata HTTP control-plane API over Unix socket and/or TLS TCP.
type Server struct {
	cfg             *config.Config
	logger          *slog.Logger
	readyCheck      ReadyCheck
	auditLogger     AuditLogger
	rateLimiter     *RateLimiter
	unixGIDOverride *uint32
	authorizer      *Authorizer
	mux             *http.ServeMux
	handler         http.Handler

	mu        sync.Mutex
	listeners []net.Listener
	httpSrvs  []*http.Server
	unixPath  string
}

// NewServer constructs an API Server wired with health endpoints, request IDs,
// structured logging, panic recovery, body size caps, and deny-by-default auth.
func NewServer(opts ServerOptions) (*Server, error) {
	if opts.Config == nil {
		return nil, errors.New("api server requires non-nil config")
	}
	logger := opts.Logger
	if logger == nil {
		var err error
		logger, err = log.New(opts.Config.Log.Level, opts.Config.Log.Format, nil)
		if err != nil {
			return nil, err
		}
	}

	auth, err := NewAuthorizer(AuthOptions{
		UnixGroup:       opts.Config.Listen.UnixGroup,
		UnixGIDOverride: opts.unixGIDOverrideOrNil(),
		RequireMTLS:     opts.Config.TLS.ClientCA != "",
		BearerTokenFile: opts.Config.Listen.BearerTokenFile,
	})
	if err != nil {
		return nil, fmt.Errorf("init api authorizer: %w", err)
	}

	rl := NewRateLimiter(RateLimiterOptions{
		ReadRPS:     opts.Config.Listen.RateLimitReadRPS,
		ReadBurst:   opts.Config.Listen.RateLimitReadBurst,
		MutateRPS:   opts.Config.Listen.RateLimitMutateRPS,
		MutateBurst: opts.Config.Listen.RateLimitMutateBurst,
	})

	mux := http.NewServeMux()
	s := &Server{
		cfg:             opts.Config,
		logger:          logger,
		readyCheck:      opts.ReadyCheck,
		auditLogger:     opts.AuditLogger,
		rateLimiter:     rl,
		unixGIDOverride: opts.UnixGIDOverride,
		authorizer:      auth,
		mux:             mux,
	}
	s.registerBaseRoutes()

	var root http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pattern := mux.Handler(r)
		if pattern == "" {
			WriteError(w, r, http.StatusNotFound, "not_found", "endpoint not found", map[string]string{
				"method": r.Method,
				"path":   r.URL.Path,
			})
			return
		}
		mux.ServeHTTP(w, r)
	})

	root = s.sizeCapMiddleware(root)
	root = s.auditMiddleware(root)
	root = s.rateLimiter.Middleware(root)
	root = auth.Middleware(root)
	root = s.loggingMiddleware(root)
	root = s.requestIDMiddleware(root)
	root = s.recoverMiddleware(root)
	s.handler = root

	if opts.Config.Listen.Unix != "" && opts.UnixGIDOverride == nil {
		grpName := strings.TrimSpace(opts.Config.Listen.UnixGroup)
		switch grpName {
		case "":
			logger.Warn("listen.unix_group is empty; falling back to root-only unix socket access")
		default:
			if _, lookupErr := user.LookupGroup(grpName); lookupErr != nil {
				logger.Warn("configured listen.unix_group not found; falling back to root-only unix socket access",
					slog.String("unix_group", grpName),
					slog.String("error", lookupErr.Error()),
				)
			}
		}
	}

	return s, nil
}

func (opts ServerOptions) unixGIDOverrideOrNil() *uint32 {
	return opts.UnixGIDOverride
}

func (s *Server) registerBaseRoutes() {
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		WriteJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
	})
	s.mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if s.readyCheck != nil {
			if err := s.readyCheck(r.Context()); err != nil {
				WriteError(w, r, http.StatusServiceUnavailable, "not_ready", "daemon dependencies are not ready", err.Error())
				return
			}
		}
		WriteJSON(w, http.StatusOK, HealthResponse{Status: "ok"})
	})
}

// RegisterRoutes exposes the protected ServeMux so additional feature modules
// can mount endpoints behind the auth, size-cap, and request-ID middleware stack.
func (s *Server) RegisterRoutes(fn func(mux *http.ServeMux)) {
	if fn != nil {
		fn(s.mux)
	}
}

// Handler returns the complete middleware-wrapped HTTP handler (useful for testing).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// Mux returns the underlying ServeMux used by the API server.
func (s *Server) Mux() *http.ServeMux {
	return s.mux
}

// Start binds all configured listeners (Unix domain socket and/or TLS TCP)
// without blocking. Use Shutdown to stop gracefully.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.listeners) > 0 {
		return errors.New("api server already started")
	}

	if s.cfg.Listen.Unix != "" {
		ln, err := s.bindUnixListener(s.cfg.Listen.Unix)
		if err != nil {
			_ = s.closeLocked()
			return err
		}
		s.listeners = append(s.listeners, ln)
		s.unixPath = s.cfg.Listen.Unix

		srv := &http.Server{
			Handler:           s.handler,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
			ConnContext: func(ctx context.Context, c net.Conn) context.Context {
				uc, ok := c.(*net.UnixConn)
				if !ok {
					return ctx
				}
				peer, credErr := readUnixPeerCred(uc)
				if credErr != nil {
					s.logger.WarnContext(ctx, "failed reading unix socket peer credentials", slog.String("error", credErr.Error()))
					return WithPeerIdentity(ctx, &PeerIdentity{Transport: "unix", HasUnixID: false})
				}
				return WithPeerIdentity(ctx, peer)
			},
		}
		s.httpSrvs = append(s.httpSrvs, srv)
		go func() {
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("unix API listener stopped unexpectedly", slog.String("error", err.Error()))
			}
		}()
	}

	if s.cfg.Listen.TCP != "" {
		tlsCfg, err := BuildServerTLSConfig(s.cfg.TLS.Cert, s.cfg.TLS.Key, s.cfg.TLS.ClientCA)
		if err != nil {
			_ = s.closeLocked()
			return err
		}
		var lc net.ListenConfig
		rawLn, err := lc.Listen(context.Background(), "tcp", s.cfg.Listen.TCP)
		if err != nil {
			_ = s.closeLocked()
			return fmt.Errorf("listen tcp %q: %w", s.cfg.Listen.TCP, err)
		}
		tlsLn := tls.NewListener(rawLn, tlsCfg)
		s.listeners = append(s.listeners, tlsLn)

		srv := &http.Server{
			Handler:           s.handler,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       120 * time.Second,
		}
		s.httpSrvs = append(s.httpSrvs, srv)
		go func() {
			if err := srv.Serve(tlsLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("tcp API listener stopped unexpectedly", slog.String("error", err.Error()))
			}
		}()
	}

	return nil
}

// ListenAddrs returns the bound network addresses for active listeners.
func (s *Server) ListenAddrs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.listeners))
	for i, ln := range s.listeners {
		out[i] = ln.Addr().String()
	}
	return out
}

// Shutdown gracefully stops all HTTP servers and removes any Unix socket created.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	srvs := append([]*http.Server(nil), s.httpSrvs...)
	unixPath := s.unixPath
	s.httpSrvs = nil
	s.listeners = nil
	s.unixPath = ""
	s.mu.Unlock()

	var errs []error
	for _, srv := range srvs {
		if err := srv.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if unixPath != "" {
		if err := os.Remove(unixPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Server) closeLocked() error {
	var errs []error
	for _, ln := range s.listeners {
		if err := ln.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	s.listeners = nil
	s.httpSrvs = nil
	if s.unixPath != "" {
		_ = os.Remove(s.unixPath)
		s.unixPath = ""
	}
	return errors.Join(errs...)
}

func (s *Server) bindUnixListener(sockPath string) (net.Listener, error) {
	clean := filepath.Clean(sockPath)
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create unix socket dir %q: %w", dir, err)
	}
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to overwrite non-socket file at %q", clean)
		}
		if rmErr := os.Remove(clean); rmErr != nil {
			return nil, fmt.Errorf("remove stale socket %q: %w", clean, rmErr)
		}
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "unix", clean)
	if err != nil {
		return nil, fmt.Errorf("listen unix %q: %w", clean, err)
	}
	// #nosec G302 -- socket must be group rw (0660) for members of listen.unix_group; SO_PEERCRED enforces auth
	if err := os.Chmod(clean, 0o660); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod unix socket %q: %w", clean, err)
	}
	if os.Geteuid() == 0 {
		switch {
		case s.unixGIDOverride != nil:
			if cErr := os.Chown(clean, 0, int(*s.unixGIDOverride)); cErr != nil {
				_ = ln.Close()
				return nil, fmt.Errorf("chown unix socket %q to 0:%d: %w", clean, *s.unixGIDOverride, cErr)
			}
		case strings.TrimSpace(s.cfg.Listen.UnixGroup) != "":
			if grp, gErr := user.LookupGroup(strings.TrimSpace(s.cfg.Listen.UnixGroup)); gErr == nil {
				if gid, pErr := strconv.Atoi(grp.Gid); pErr == nil {
					if cErr := os.Chown(clean, 0, gid); cErr != nil {
						_ = ln.Close()
						return nil, fmt.Errorf("chown unix socket %q to 0:%d: %w", clean, gid, cErr)
					}
				}
			}
		}
	}
	return ln, nil
}

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.ErrorContext(r.Context(), "panic in API handler", slog.Any("panic", rec))
				WriteError(w, r, http.StatusInternalServerError, "internal_error", "internal server error", nil)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get("X-Request-Id"))
		if reqID == "" || len(reqID) > 128 {
			reqID = log.NewRequestID()
		}
		w.Header().Set("X-Request-Id", reqID)
		ctx := log.WithRequestID(r.Context(), reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Flush() {
	if fl, ok := r.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.logger.InfoContext(r.Context(), "http request",
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", rec.status),
			slog.Duration("duration", time.Since(start)),
		)
	})
}

func (s *Server) sizeCapMiddleware(next http.Handler) http.Handler {
	maxBytes := s.cfg.Listen.MaxRequestBytes
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && isHomeFileRoute(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > maxBytes {
			WriteError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "request Content-Length exceeds maximum allowed size", map[string]int64{
				"limit_bytes": maxBytes,
			})
			return
		}
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func isHomeFileRoute(urlPath string) bool {
	trimmed := strings.TrimPrefix(urlPath, "/v1/sandboxes/")
	if trimmed == urlPath || trimmed == "" {
		return false
	}
	id, rest, ok := strings.Cut(trimmed, "/")
	if !ok || id == "" {
		return false
	}
	return strings.HasPrefix(rest, "home/files/")
}
