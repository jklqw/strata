package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

var version = "dev"

//go:embed templates/*.html static/* static/vendor/*
var embeddedFS embed.FS

type consoleConfig struct {
	listen          string
	daemon          string
	tlsCA           string
	tlsCert         string
	tlsKey          string
	bearerTokenFile string
	tokenFile       string
	sessionTTL      time.Duration
}

type consoleServer struct {
	cfg      consoleConfig
	port     int
	auth     *authManager
	client   *client.Client
	logger   *slog.Logger
	loginTpl *template.Template
	indexTpl *template.Template
	staticFS http.Handler
}

func newConsoleServer(cfg consoleConfig, port int, auth *authManager, cli *client.Client, logger *slog.Logger) (*consoleServer, error) {
	loginTpl, err := template.ParseFS(embeddedFS, "templates/login.html")
	if err != nil {
		return nil, fmt.Errorf("parse login template: %w", err)
	}
	indexTpl, err := template.ParseFS(embeddedFS, "templates/index.html")
	if err != nil {
		return nil, fmt.Errorf("parse index template: %w", err)
	}
	sub, err := fs.Sub(embeddedFS, "static")
	if err != nil {
		return nil, fmt.Errorf("sub static fs: %w", err)
	}
	return &consoleServer{
		cfg:      cfg,
		port:     port,
		auth:     auth,
		client:   cli,
		logger:   logger,
		loginTpl: loginTpl,
		indexTpl: indexTpl,
		staticFS: http.FileServer(http.FS(sub)),
	}, nil
}

func (s *consoleServer) routes() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated static assets & login routes (still guarded by Host + CSP headers).
	mux.Handle("GET /static/", http.StripPrefix("/static/", s.staticFS))
	mux.HandleFunc("GET /login", s.handleLoginPage)
	mux.HandleFunc("POST /login", s.handleLoginSubmit)
	mux.HandleFunc("POST /logout", s.requireSession(s.handleLogout))

	// Authenticated app shell & metadata.
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /console/api/me", s.requireSession(s.handleMe))

	// Authenticated streaming proxy & WebSocket terminal relay.
	mux.HandleFunc("/console/api/proxy/", s.requireSession(s.handleProxy))
	mux.HandleFunc("GET /console/api/ws/sandboxes/{id}/terminal", s.requireSession(s.handleTerminalWS))

	return s.securityMiddleware(mux)
}

func (s *consoleServer) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedHostHeader(r.Host, s.port) {
			setSecurityHeaders(w, s.port, "no-store")
			writeJSONError(w, http.StatusForbidden, "invalid Host header (loopback only)")
			return
		}
		cc := "no-store"
		if strings.HasPrefix(r.URL.Path, "/static/vendor/") {
			cc = "private, max-age=3600"
		}
		setSecurityHeaders(w, s.port, cc)

		// Reject traversal attempts on proxy routes before http.ServeMux cleans/redirects them.
		if strings.HasPrefix(r.URL.Path, proxyPrefix) {
			rawSub := strings.TrimPrefix(r.URL.EscapedPath(), proxyPrefix)
			if strings.Contains(rawSub, "..") || strings.Contains(strings.ToLower(rawSub), "%2e%2e") {
				writeJSONError(w, http.StatusBadRequest, "disallowed proxy target path")
				return
			}
		}

		// Enforce Origin on every mutating request (when Origin is sent).
		if isMutatingMethod(r.Method) && !isAllowedOriginHeader(r.Header.Get("Origin"), s.port, false) {
			writeJSONError(w, http.StatusForbidden, "invalid Origin header")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *consoleServer) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess := s.auth.sessionFromRequest(r)
		if sess == nil {
			writeJSONError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if isMutatingMethod(r.Method) {
			if !s.auth.verifyCSRF(sess, r.Header.Get(csrfHeaderName)) {
				writeJSONError(w, http.StatusForbidden, "invalid or missing CSRF token")
				return
			}
		}
		next.ServeHTTP(w, r)
	}
}

func (s *consoleServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	sess := s.auth.sessionFromRequest(r)
	if sess == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.indexTpl.Execute(w, map[string]any{
		"Version":   version,
		"CSRFToken": sess.csrfToken,
		"Daemon":    s.cfg.daemon,
	}); err != nil {
		s.logger.Error("render index template", slog.String("err", err.Error()))
	}
}

func (s *consoleServer) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if s.auth.sessionFromRequest(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	errMsg := ""
	if tok := strings.TrimSpace(r.URL.Query().Get("token")); tok != "" {
		sess, err := s.auth.exchangeToken(remoteClientIP(r), tok)
		if err == nil {
			c := isValidSessionCookie(sess)
			http.SetCookie(w, &c)
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if errors.Is(err, errRateLimited) {
			w.WriteHeader(http.StatusTooManyRequests)
		} else {
			w.WriteHeader(http.StatusUnauthorized)
		}
		errMsg = err.Error()
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.loginTpl.Execute(w, map[string]any{
		"Version": version,
		"Error":   errMsg,
	}); err != nil {
		s.logger.Error("render login template", slog.String("err", err.Error()))
	}
}

func (s *consoleServer) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	token := ""
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			Token string `json:"token"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
		token = body.Token
	} else {
		if err := r.ParseForm(); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid form body")
			return
		}
		token = r.FormValue("token")
	}

	sess, err := s.auth.exchangeToken(remoteClientIP(r), token)
	if err != nil {
		status := http.StatusUnauthorized
		if errors.Is(err, errRateLimited) {
			status = http.StatusTooManyRequests
		}
		s.logger.Warn("console login failed", slog.String("remote", remoteClientIP(r)), slog.String("reason", err.Error()))
		if strings.Contains(r.Header.Get("Accept"), "application/json") || strings.Contains(r.Header.Get("Content-Type"), "application/json") {
			writeJSONError(w, status, err.Error())
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_ = s.loginTpl.Execute(w, map[string]any{
			"Version": version,
			"Error":   err.Error(),
		})
		return
	}

	c := isValidSessionCookie(sess)
	http.SetCookie(w, &c)
	s.logger.Info("console login succeeded", slog.String("remote", remoteClientIP(r)))
	if strings.Contains(r.Header.Get("Accept"), "application/json") || strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":         true,
			"csrf_token": sess.csrfToken,
			"expires_at": sess.expiresAt,
		})
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *consoleServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.auth.revokeSession(r)
	c := clearSessionCookie()
	http.SetCookie(w, &c)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *consoleServer) handleMe(w http.ResponseWriter, r *http.Request) {
	sess := s.auth.sessionFromRequest(r)
	if sess == nil {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return
	}
	daemonSafe := s.cfg.daemon
	writeJSON(w, http.StatusOK, map[string]any{
		"version":     version,
		"daemon":      daemonSafe,
		"listen":      s.cfg.listen,
		"csrf_token":  sess.csrfToken,
		"expires_at":  sess.expiresAt,
		"session_ttl": s.cfg.sessionTTL.String(),
		"tls_enabled": s.cfg.tlsCert != "" || s.cfg.tlsCA != "",
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}

func main() {
	var cfg consoleConfig
	flag.StringVar(&cfg.listen, "listen", "127.0.0.1:8088", "Loopback HTTP listen address (127.0.0.1:<port> or [::1]:<port> only)")
	flag.StringVar(&cfg.daemon, "daemon", "unix://"+client.DefaultUnixSocket, "stratad endpoint (unix://..., https://..., or http://...)")
	flag.StringVar(&cfg.tlsCA, "tls-ca", "", "Optional CA certificate PEM for mTLS TCP daemon")
	flag.StringVar(&cfg.tlsCert, "tls-cert", "", "Optional client certificate PEM for mTLS TCP daemon")
	flag.StringVar(&cfg.tlsKey, "tls-key", "", "Optional client key PEM for mTLS TCP daemon")
	flag.StringVar(&cfg.bearerTokenFile, "bearer-token-file", "", "Optional file containing stratad bearer token")
	flag.StringVar(&cfg.tokenFile, "token-file", defaultTokenFile(), "Path to write the startup one-time login token (mode 0600)")
	flag.DurationVar(&cfg.sessionTTL, "session-ttl", 12*time.Hour, "Console browser session lifetime")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("strata-console %s\n", version)
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	bindHost, port, err := validateLoopbackListen(cfg.listen)
	if err != nil {
		logger.Error("invalid listen address", slog.String("err", err.Error()))
		os.Exit(1)
	}

	cli, err := client.New(client.Options{
		Host:            cfg.daemon,
		TLSCAFile:       cfg.tlsCA,
		TLSCertFile:     cfg.tlsCert,
		TLSKeyFile:      cfg.tlsKey,
		BearerTokenFile: cfg.bearerTokenFile,
		Timeout:         30 * time.Second,
	})
	if err != nil {
		logger.Error("initialize daemon client", slog.String("err", err.Error()))
		os.Exit(1)
	}

	auth, startupToken, err := newAuthManager(cfg.sessionTTL)
	if err != nil {
		logger.Error("initialize auth manager", slog.String("err", err.Error()))
		os.Exit(1)
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", net.JoinHostPort(bindHost, fmt.Sprintf("%d", port)))
	if err != nil {
		logger.Error("listen failed", slog.String("err", err.Error()))
		os.Exit(1)
	}
	actualPort := ln.Addr().(*net.TCPAddr).Port
	cfg.listen = net.JoinHostPort(bindHost, fmt.Sprintf("%d", actualPort))

	if err := writeTokenFileAtomic(cfg.tokenFile, startupToken); err != nil {
		_ = ln.Close()
		logger.Error("write token file", slog.String("path", cfg.tokenFile), slog.String("err", err.Error()))
		os.Exit(1)
	}

	srv, err := newConsoleServer(cfg, actualPort, auth, cli, logger)
	if err != nil {
		_ = os.Remove(cfg.tokenFile)
		_ = ln.Close()
		logger.Error("initialize console server", slog.String("err", err.Error()))
		os.Exit(1)
	}
	defer func() { _ = os.Remove(cfg.tokenFile) }()

	httpSrv := &http.Server{
		Handler:           srv.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	_, _ = fmt.Fprintf(os.Stdout, "strata-console %s listening on http://%s\n", version, cfg.listen)
	_, _ = fmt.Fprintf(os.Stdout, "daemon:     %s\n", cfg.daemon)
	_, _ = fmt.Fprintf(os.Stdout, "login URL:  http://%s/login?token=%s\n", cfg.listen, startupToken)
	_, _ = fmt.Fprintf(os.Stdout, "token file: %s (mode 0600)\n", cfg.tokenFile)
	_, _ = fmt.Fprintln(os.Stdout, "NOTE: DEV/TEST tool only. Never expose this port beyond localhost.")

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shCtx)
	}()

	if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("http serve error", slog.String("err", err.Error()))
		stop()
		_ = os.Remove(cfg.tokenFile)
		os.Exit(1) //nolint:gocritic // cleaned up explicitly above before exit
	}
}
