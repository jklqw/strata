package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func newTestConsole(t *testing.T, fakeDaemon http.Handler) (*consoleServer, string, *authManager) {
	t.Helper()
	ts := httptest.NewServer(fakeDaemon)
	t.Cleanup(ts.Close)

	cli, err := client.New(client.Options{
		Host:        ts.URL,
		BearerToken: "daemon-secret-should-stay-hidden",
		Timeout:     5 * time.Second,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	auth, tok, err := newAuthManager(10 * time.Minute)
	if err != nil {
		t.Fatalf("newAuthManager: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv, err := newConsoleServer(consoleConfig{listen: "127.0.0.1:8088", daemon: ts.URL, sessionTTL: 10 * time.Minute}, 8088, auth, cli, logger)
	if err != nil {
		t.Fatalf("newConsoleServer: %v", err)
	}
	return srv, tok, auth
}

func loginForTest(t *testing.T, h http.Handler, tok string) (*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://127.0.0.1:8088/login", strings.NewReader(`{"token":"`+tok+`"}`))
	req.Host = "127.0.0.1:8088"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:8088")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", rec.Code, rec.Body.String())
	}
	var body struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	var sessCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatal("missing session cookie")
	}
	if !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("insecure cookie flags: HttpOnly=%v SameSite=%v", sessCookie.HttpOnly, sessCookie.SameSite)
	}
	return sessCookie, body.CSRFToken
}

func TestValidateLoopbackListen(t *testing.T) {
	okAddrs := []string{"127.0.0.1:8088", "localhost:8088", "[::1]:8088", "127.0.0.1:0"}
	for _, a := range okAddrs {
		if _, _, err := validateLoopbackListen(a); err != nil {
			t.Errorf("expected %q allowed, got %v", a, err)
		}
	}
	badAddrs := []string{"0.0.0.0:8088", "[::]:8088", "192.168.1.10:8088", "10.0.0.1:8088", "example.com:8088", "invalid"}
	for _, a := range badAddrs {
		if _, _, err := validateLoopbackListen(a); err == nil {
			t.Errorf("expected %q refused", a)
		}
	}
}

func TestAuthTokenOneTimeRateLimitAndExpiry(t *testing.T) {
	srv, tok, auth := newTestConsole(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	h := srv.routes()

	now := time.Now()
	auth.nowFn = func() time.Time { return now }

	// Wrong token rejected.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://127.0.0.1:8088/login", strings.NewReader(`{"token":"bad"}`))
	req.Host = "127.0.0.1:8088"
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "127.0.0.1:50000"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad token, got %d", rec.Code)
	}

	// Valid token succeeds once.
	cookie, _ := loginForTest(t, h, tok)

	// Reusing the one-time token fails.
	req2 := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://127.0.0.1:8088/login", strings.NewReader(`{"token":"`+tok+`"}`))
	req2.Host = "127.0.0.1:8088"
	req2.Header.Set("Content-Type", "application/json")
	req2.RemoteAddr = "127.0.0.1:50001"
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on token reuse, got %d", rec2.Code)
	}

	// Expiry invalidates the session.
	now = now.Add(11 * time.Minute)
	meReq := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:8088/console/api/me", nil)
	meReq.Host = "127.0.0.1:8088"
	meReq.AddCookie(cookie)
	meRec := httptest.NewRecorder()
	h.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired session, got %d", meRec.Code)
	}

	// Rate limit after 10 failures from the same IP.
	auth2, _, _ := newAuthManager(time.Minute)
	for i := 0; i < maxFailedAttempts; i++ {
		if _, err := auth2.exchangeToken("127.0.0.1", "wrong"); err == nil {
			t.Fatal("expected failure")
		}
	}
	if _, err := auth2.exchangeToken("127.0.0.1", "wrong"); !errors.Is(err, errRateLimited) {
		t.Fatalf("expected errRateLimited, got %v", err)
	}
}

func TestHostOriginCSRFAndWSChecks(t *testing.T) {
	srv, tok, _ := newTestConsole(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	h := srv.routes()
	cookie, csrf := loginForTest(t, h, tok)

	// Host header DNS rebinding rejected.
	rHost := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://evil.example:8088/", nil)
	rHost.Host = "evil.example:8088"
	recHost := httptest.NewRecorder()
	h.ServeHTTP(recHost, rHost)
	if recHost.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Host, got %d", recHost.Code)
	}
	if csp := recHost.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("missing strict CSP header: %q", csp)
	}
	if recHost.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}

	// Mutating request with bad Origin rejected.
	rOrig := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://127.0.0.1:8088/console/api/proxy/v1/sandboxes", strings.NewReader(`{}`))
	rOrig.Host = "127.0.0.1:8088"
	rOrig.Header.Set("Origin", "http://evil.example")
	rOrig.Header.Set(csrfHeaderName, csrf)
	rOrig.AddCookie(cookie)
	recOrig := httptest.NewRecorder()
	h.ServeHTTP(recOrig, rOrig)
	if recOrig.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Origin, got %d", recOrig.Code)
	}

	// Mutating request without CSRF rejected.
	rCSRF := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "http://127.0.0.1:8088/console/api/proxy/v1/sandboxes", strings.NewReader(`{}`))
	rCSRF.Host = "127.0.0.1:8088"
	rCSRF.Header.Set("Origin", "http://127.0.0.1:8088")
	rCSRF.AddCookie(cookie)
	recCSRF := httptest.NewRecorder()
	h.ServeHTTP(recCSRF, rCSRF)
	if recCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing CSRF, got %d", recCSRF.Code)
	}

	// WebSocket upgrade missing Origin rejected.
	rWS := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:8088/console/api/ws/sandboxes/sb-1/terminal", nil)
	rWS.Host = "127.0.0.1:8088"
	rWS.AddCookie(cookie)
	recWS := httptest.NewRecorder()
	h.ServeHTTP(recWS, rWS)
	if recWS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for WS missing Origin, got %d", recWS.Code)
	}
}

func TestProxySecurityHeadersTraversalAndHTMLRewrite(t *testing.T) {
	var seenAuth, seenCookie, seenCSRF, seenIfMatch string
	fake := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenCookie = r.Header.Get("Cookie")
		seenCSRF = r.Header.Get(csrfHeaderName)
		seenIfMatch = r.Header.Get("If-Match")
		if strings.Contains(r.URL.Path, "xss") {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<img src=x onerror=alert(1)>`))
			return
		}
		w.Header().Set("ETag", `"v2"`)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"name":"<img src=x onerror=alert(1)>"}`))
	})
	srv, tok, _ := newTestConsole(t, fake)
	h := srv.routes()
	cookie, csrf := loginForTest(t, h, tok)

	// Path traversal rejected.
	for _, bad := range []string{
		"/console/api/proxy/v1/sandboxes/../../etc/passwd",
		"/console/api/proxy/v1/sandboxes/%2e%2e/%2e%2e/etc/passwd",
		"/console/api/proxy/admin/secret",
	} {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:8088"+bad, nil)
		req.Host = "127.0.0.1:8088"
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("traversal %q expected 400, got %d", bad, rec.Code)
		}
	}

	// Normal mutation strips browser Cookie/CSRF, injects daemon bearer token, forwards If-Match & ETag.
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "http://127.0.0.1:8088/console/api/proxy/v1/sandboxes/sb-1/home/files/a.txt", bytes.NewBufferString("hello"))
	req.Host = "127.0.0.1:8088"
	req.Header.Set("Origin", "http://127.0.0.1:8088")
	req.Header.Set(csrfHeaderName, csrf)
	req.Header.Set("If-Match", `"v1"`)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("proxy PUT failed: %d %s", rec.Code, rec.Body.String())
	}
	if seenAuth != "Bearer daemon-secret-should-stay-hidden" {
		t.Errorf("expected daemon bearer injected, got %q", seenAuth)
	}
	if seenCookie != "" || seenCSRF != "" {
		t.Errorf("browser auth leaked to daemon: cookie=%q csrf=%q", seenCookie, seenCSRF)
	}
	if seenIfMatch != `"v1"` || rec.Header().Get("ETag") != `"v2"` {
		t.Errorf("ETag/If-Match not preserved: req=%q resp=%q", seenIfMatch, rec.Header().Get("ETag"))
	}

	// Proxied text/html downgraded to text/plain.
	rHTML := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://127.0.0.1:8088/console/api/proxy/v1/sandboxes/xss", nil)
	rHTML.Host = "127.0.0.1:8088"
	rHTML.AddCookie(cookie)
	recHTML := httptest.NewRecorder()
	h.ServeHTTP(recHTML, rHTML)
	if ct := recHTML.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("expected text/plain downgrade for proxied html, got %q", ct)
	}
}

func TestLoginTemplateEscapesXSS(t *testing.T) {
	srv, _, _ := newTestConsole(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	var buf bytes.Buffer
	payload := `"><script>alert(1)</script><img src=x onerror=alert(2)>`
	if err := srv.loginTpl.Execute(&buf, map[string]any{"Version": "test", "Error": payload}); err != nil {
		t.Fatalf("execute loginTpl: %v", err)
	}
	out := buf.String()
	if strings.Contains(out, "<script>alert(1)</script>") || strings.Contains(out, "<img src=x") {
		t.Fatalf("login template failed to escape XSS payload: %s", out)
	}
}

func TestTokenFilePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tok")
	if err := writeTokenFileAtomic(path, "abcdef"); err != nil {
		t.Fatalf("writeTokenFileAtomic: %v", err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 token file perm, got %o", perm)
	}
	// Ensure url import is exercised cleanly with query-encoded paths.
	if !sanitizeProxyTargetPath("/v1/sandboxes/sb-1/home/files/" + url.PathEscape("a b.txt")) {
		t.Fatal("expected valid home file path accepted")
	}
}
