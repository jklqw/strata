package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "strata_console_session"
	csrfHeaderName    = "X-CSRF-Token"
	maxFailedAttempts = 10
	rateLimitWindow   = time.Minute
	maxSessions       = 32
)

type session struct {
	id        string
	csrfToken string
	expiresAt time.Time
}

type authManager struct {
	mu           sync.Mutex
	startupToken []byte
	tokenUsed    bool
	sessionTTL   time.Duration
	sessions     map[string]*session
	failures     map[string][]time.Time
	nowFn        func() time.Time
}

func newAuthManager(sessionTTL time.Duration) (*authManager, string, error) {
	if sessionTTL <= 0 {
		sessionTTL = 12 * time.Hour
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, "", fmt.Errorf("generate startup token: %w", err)
	}
	hexToken := hex.EncodeToString(buf)
	return &authManager{
		startupToken: []byte(hexToken),
		sessionTTL:   sessionTTL,
		sessions:     make(map[string]*session),
		failures:     make(map[string][]time.Time),
		nowFn:        time.Now,
	}, hexToken, nil
}

func (a *authManager) now() time.Time {
	if a.nowFn != nil {
		return a.nowFn()
	}
	return time.Now()
}

func (a *authManager) isRateLimited(remoteIP string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cutoff := a.now().Add(-rateLimitWindow)
	return len(a.pruneFailuresLocked(remoteIP, cutoff)) >= maxFailedAttempts
}

func (a *authManager) pruneFailuresLocked(ip string, cutoff time.Time) []time.Time {
	orig := a.failures[ip]
	if len(orig) == 0 {
		return nil
	}
	out := orig[:0]
	for _, ts := range orig {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	if len(out) == 0 {
		delete(a.failures, ip)
		return nil
	}
	a.failures[ip] = out
	return out
}

func (a *authManager) pruneExpiredLocked(now time.Time) {
	for id, s := range a.sessions {
		if !s.expiresAt.After(now) {
			delete(a.sessions, id)
		}
	}
}

// exchangeToken checks the one-time startup token in constant time and mints a session.
// Returns (session, err) where err is errRateLimited, errTokenUsed, or errInvalidToken.
var (
	errRateLimited  = errors.New("too many failed login attempts")
	errTokenUsed    = errors.New("startup token already exchanged")
	errInvalidToken = errors.New("invalid login token")
)

func (a *authManager) exchangeToken(remoteIP, candidate string) (*session, error) {
	if a.isRateLimited(remoteIP) {
		return nil, errRateLimited
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.tokenUsed {
		now := a.now()
		cutoff := now.Add(-rateLimitWindow)
		a.failures[remoteIP] = append(a.pruneFailuresLocked(remoteIP, cutoff), now)
		return nil, errTokenUsed
	}

	cand := []byte(strings.TrimSpace(candidate))
	// Always perform constant-time compare against startupToken.
	match := len(cand) == len(a.startupToken) && subtle.ConstantTimeCompare(cand, a.startupToken) == 1
	if !match {
		now := a.now()
		cutoff := now.Add(-rateLimitWindow)
		a.failures[remoteIP] = append(a.pruneFailuresLocked(remoteIP, cutoff), now)
		return nil, errInvalidToken
	}

	now := a.now()
	a.pruneExpiredLocked(now)
	if len(a.sessions) >= maxSessions {
		for id := range a.sessions {
			delete(a.sessions, id)
			break
		}
	}

	sidBytes := make([]byte, 32)
	csrfBytes := make([]byte, 32)
	if _, err := rand.Read(sidBytes); err != nil {
		return nil, fmt.Errorf("generate session id: %w", err)
	}
	if _, err := rand.Read(csrfBytes); err != nil {
		return nil, fmt.Errorf("generate csrf token: %w", err)
	}

	sess := &session{
		id:        hex.EncodeToString(sidBytes),
		csrfToken: hex.EncodeToString(csrfBytes),
		expiresAt: now.Add(a.sessionTTL),
	}
	a.sessions[sess.id] = sess
	a.tokenUsed = true
	// Clear the startup token from memory after exchange.
	for i := range a.startupToken {
		a.startupToken[i] = 0
	}
	return sess, nil
}

func (a *authManager) sessionFromRequest(r *http.Request) *session {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c == nil || c.Value == "" {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for id, s := range a.sessions {
		if !s.expiresAt.After(now) {
			delete(a.sessions, id)
			continue
		}
		if len(id) == len(c.Value) && subtle.ConstantTimeCompare([]byte(id), []byte(c.Value)) == 1 {
			cp := *s
			return &cp
		}
	}
	return nil
}

func (a *authManager) revokeSession(r *http.Request) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c == nil || c.Value == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.sessions, c.Value)
}

func (a *authManager) verifyCSRF(s *session, candidate string) bool {
	if s == nil || candidate == "" {
		return false
	}
	return len(candidate) == len(s.csrfToken) && subtle.ConstantTimeCompare([]byte(candidate), []byte(s.csrfToken)) == 1
}

// validateLoopbackListen strictly requires listenAddr to bind a loopback IP on an explicit port.
// Returns (normalizedHost, port, error).
func validateLoopbackListen(listenAddr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return "", 0, fmt.Errorf("invalid --listen %q (expected 127.0.0.1:<port>): %w", listenAddr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid --listen port %q", portStr)
	}
	if strings.EqualFold(host, "localhost") {
		return "127.0.0.1", port, nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return "", 0, fmt.Errorf("refusing non-loopback --listen address %q: strata-console only binds loopback", listenAddr)
	}
	return ip.String(), port, nil
}

func isAllowedHostHeader(hostHeader string, port int) bool {
	h := strings.TrimSpace(strings.ToLower(hostHeader))
	p := strconv.Itoa(port)
	return h == "127.0.0.1:"+p || h == "localhost:"+p || h == "[::1]:"+p
}

func isAllowedOriginHeader(originHeader string, port int, required bool) bool {
	orig := strings.TrimSpace(originHeader)
	if orig == "" {
		return !required
	}
	u, err := url.Parse(orig)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return isAllowedHostHeader(u.Host, port)
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

func remoteClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}

func setSecurityHeaders(w http.ResponseWriter, port int, cacheControl string) {
	p := strconv.Itoa(port)
	csp := fmt.Sprintf(
		"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws://127.0.0.1:%s ws://localhost:%s ws://[::1]:%s; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
		p, p, p,
	)
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	if cacheControl != "" {
		h.Set("Cache-Control", cacheControl)
	}
}

func defaultTokenFile() string {
	if dir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); dir != "" {
		return filepath.Join(dir, "strata-console.token")
	}
	if dir := strings.TrimSpace(os.Getenv("STRATA_DATA_DIR")); dir != "" {
		return filepath.Join(dir, "strata-console.token")
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("strata-console-%d.token", os.Getuid()))
}

func writeTokenFileAtomic(path, token string) error {
	clean := filepath.Clean(path)
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir token dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".strata-console-token-*")
	if err != nil {
		return fmt.Errorf("create temp token file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod token file: %w", err)
	}
	if _, err := tmp.WriteString(token + "\n"); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write token file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close token file: %w", err)
	}
	if err := os.Rename(tmpName, clean); err != nil {
		return fmt.Errorf("rename token file: %w", err)
	}
	cleanup = false
	return nil
}

func isValidSessionCookie(s *session) http.Cookie {
	// Loopback-only HTTP dev console (never served over public networks); Secure must be false on http://127.0.0.1.
	return http.Cookie{ //nolint:gosec // loopback-only HTTP dev console
		Name:     sessionCookieName,
		Value:    s.id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Expires:  s.expiresAt,
	}
}

func clearSessionCookie() http.Cookie {
	return http.Cookie{ //nolint:gosec // loopback-only HTTP dev console
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	}
}
