package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/log"
)

func testBaseConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.DataDir = t.TempDir()
	cfg.BlobStore.LocalFS.Path = filepath.Join(cfg.DataDir, "blobs")
	cfg.Listen.Unix = ""
	cfg.Listen.TCP = ""
	return cfg
}

func doGet(t *testing.T, client *http.Client, targetURL string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	return client.Do(req)
}

func TestDenyByDefaultUnauthenticated(t *testing.T) {
	cfg := testBaseConfig(t)
	cfg.Listen.Unix = filepath.Join(t.TempDir(), "strata.sock")
	logger, _ := log.New("error", "json", nil)

	srv, err := api.NewServer(api.ServerOptions{
		Config: cfg,
		Logger: logger,
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 unauthorized; body=%s", rec.Code, rec.Body.String())
	}
	var errResp api.ErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("decode error envelope failed: %v", err)
	}
	if errResp.Code != "unauthorized" || errResp.RequestID == "" {
		t.Fatalf("unexpected error envelope: %+v", errResp)
	}
}

func TestUnixSocketPeerCredAuthAndWrongGroupRejected(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_PEERCRED Unix socket auth test requires Linux")
	}

	sockDir := t.TempDir()
	sockPath := filepath.Join(sockDir, "strata.sock")
	logger, _ := log.New("error", "json", nil)

	t.Run("wrong group rejected with 403", func(t *testing.T) {
		cfg := testBaseConfig(t)
		cfg.Listen.Unix = sockPath
		cfg.Listen.UnixGroup = ""
		wrongGID := uint32(os.Getegid() + 50000)

		srv, err := api.NewServer(api.ServerOptions{
			Config:          cfg,
			Logger:          logger,
			UnixGIDOverride: &wrongGID,
		})
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		t.Cleanup(func() {
			_ = srv.Shutdown(context.Background())
		})

		client := unixHTTPClient(sockPath)
		resp, err := doGet(t, client, "http://unix/healthz")
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()

		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403 forbidden for wrong-group caller", resp.StatusCode)
		}
	})

	t.Run("authorized group allowed and readyz checks dependency", func(t *testing.T) {
		cfg := testBaseConfig(t)
		cfg.Listen.Unix = filepath.Join(sockDir, "strata-ok.sock")
		cfg.Listen.UnixGroup = ""
		goodGID := uint32(os.Getegid())

		readyErr := error(nil)
		srv, err := api.NewServer(api.ServerOptions{
			Config:          cfg,
			Logger:          logger,
			UnixGIDOverride: &goodGID,
			ReadyCheck: func(context.Context) error {
				return readyErr
			},
		})
		if err != nil {
			t.Fatalf("NewServer failed: %v", err)
		}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start failed: %v", err)
		}
		t.Cleanup(func() {
			_ = srv.Shutdown(context.Background())
		})

		client := unixHTTPClient(cfg.Listen.Unix)
		resp, err := doGet(t, client, "http://unix/healthz")
		if err != nil {
			t.Fatalf("GET /healthz failed: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("/healthz status = %d, want 200", resp.StatusCode)
		}

		resp2, err := doGet(t, client, "http://unix/readyz")
		if err != nil {
			t.Fatalf("GET /readyz failed: %v", err)
		}
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK {
			t.Fatalf("/readyz status = %d, want 200", resp2.StatusCode)
		}

		readyErr = errors.New("sqlite unavailable")
		resp3, err := doGet(t, client, "http://unix/readyz")
		if err != nil {
			t.Fatalf("GET /readyz failing check failed: %v", err)
		}
		_ = resp3.Body.Close()
		if resp3.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("/readyz unhealthy status = %d, want 503", resp3.StatusCode)
		}
	})
}

func TestMTLSTCPAuthentication(t *testing.T) {
	pkiDir := t.TempDir()
	caCert, caKey := generateCA(t, "strata-test-ca", pkiDir, "ca")
	untrustedCACert, untrustedCAKey := generateCA(t, "rogue-ca", pkiDir, "rogue")
	serverCertFile, serverKeyFile := generateLeafCert(t, caCert.cert, caKey, "127.0.0.1", true, pkiDir, "server")
	clientCertFile, clientKeyFile := generateLeafCert(t, caCert.cert, caKey, "hearth-control-plane", false, pkiDir, "client")
	rogueClientFile, rogueKeyFile := generateLeafCert(t, untrustedCACert.cert, untrustedCAKey, "rogue-client", false, pkiDir, "rogue-client")

	port := freeTCPPort(t)
	cfg := testBaseConfig(t)
	cfg.Listen.TCP = port
	cfg.TLS.Cert = serverCertFile
	cfg.TLS.Key = serverKeyFile
	cfg.TLS.ClientCA = caCert.file
	logger, _ := log.New("error", "json", nil)

	srv, err := api.NewServer(api.ServerOptions{Config: cfg, Logger: logger})
	if err != nil {
		t.Fatalf("NewServer mTLS failed: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start mTLS failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	caPool := x509.NewCertPool()
	caPEM, _ := os.ReadFile(caCert.file)
	caPool.AppendCertsFromPEM(caPEM)

	// 1. No client certificate -> rejected by mTLS handshake.
	noCertClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
		},
	}
	if resp, err := doGet(t, noCertClient, "https://"+port+"/healthz"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected TLS rejection without client cert, got status %d", resp.StatusCode)
	}

	// 2. Client cert signed by untrusted CA -> rejected.
	rogueCert, err := tls.LoadX509KeyPair(rogueClientFile, rogueKeyFile)
	if err != nil {
		t.Fatalf("load rogue keypair: %v", err)
	}
	rogueClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      caPool,
				Certificates: []tls.Certificate{rogueCert},
				MinVersion:   tls.VersionTLS12,
			},
		},
	}
	if resp, err := doGet(t, rogueClient, "https://"+port+"/healthz"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected TLS rejection for untrusted client CA, got status %d", resp.StatusCode)
	}

	// 3. Trusted mTLS client cert -> 200 OK.
	goodCert, err := tls.LoadX509KeyPair(clientCertFile, clientKeyFile)
	if err != nil {
		t.Fatalf("load good keypair: %v", err)
	}
	goodClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:      caPool,
				Certificates: []tls.Certificate{goodCert},
				MinVersion:   tls.VersionTLS12,
			},
		},
	}
	resp, err := doGet(t, goodClient, "https://"+port+"/healthz")
	if err != nil {
		t.Fatalf("trusted mTLS GET /healthz failed: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trusted mTLS status = %d, want 200", resp.StatusCode)
	}
}

func TestBearerTokenAuthAndRequestSizeCaps(t *testing.T) {
	pkiDir := t.TempDir()
	caCert, caKey := generateCA(t, "strata-bearer-ca", pkiDir, "ca")
	serverCertFile, serverKeyFile := generateLeafCert(t, caCert.cert, caKey, "127.0.0.1", true, pkiDir, "server")
	tokFile := filepath.Join(pkiDir, "bearer.token")
	if err := os.WriteFile(tokFile, []byte("test-token-value-123\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	port := freeTCPPort(t)
	cfg := testBaseConfig(t)
	cfg.Listen.TCP = port
	cfg.Listen.MaxRequestBytes = 64
	cfg.Listen.BearerTokenFile = tokFile
	cfg.TLS.Cert = serverCertFile
	cfg.TLS.Key = serverKeyFile
	logger, _ := log.New("error", "json", nil)

	srv, err := api.NewServer(api.ServerOptions{Config: cfg, Logger: logger})
	if err != nil {
		t.Fatalf("NewServer bearer failed: %v", err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		mux.HandleFunc("POST /v1/echo", func(w http.ResponseWriter, r *http.Request) {
			var payload map[string]string
			if !api.DecodeJSON(w, r, &payload) {
				return
			}
			api.WriteJSON(w, http.StatusOK, payload)
		})
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	caPool := x509.NewCertPool()
	caPEM, _ := os.ReadFile(caCert.file)
	caPool.AppendCertsFromPEM(caPEM)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
		},
	}

	// Missing bearer token -> 401.
	resp, err := doGet(t, client, "https://"+port+"/healthz")
	if err != nil {
		t.Fatalf("GET without bearer failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing bearer status = %d, want 401", resp.StatusCode)
	}

	// Wrong bearer token -> 401.
	reqBad, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+port+"/healthz", nil)
	reqBad.Header.Set("Authorization", "Bearer wrong-token")
	respBad, err := client.Do(reqBad)
	if err != nil {
		t.Fatalf("GET bad bearer failed: %v", err)
	}
	_ = respBad.Body.Close()
	if respBad.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong bearer status = %d, want 401", respBad.StatusCode)
	}

	// Oversized JSON payload with valid token -> 413 payload_too_large.
	bigBody := []byte(`{"msg":"` + strings.Repeat("a", 256) + `"}`)
	reqBig, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+port+"/v1/echo", bytes.NewReader(bigBody))
	reqBig.Header.Set("Authorization", "Bearer test-token-value-123")
	respBig, err := client.Do(reqBig)
	if err != nil {
		t.Fatalf("POST oversized failed: %v", err)
	}
	defer func() { _ = respBig.Body.Close() }()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized payload status = %d, want 413", respBig.StatusCode)
	}

	// Valid small request -> 200 OK.
	reqOK, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+port+"/v1/echo", strings.NewReader(`{"msg":"ok"}`))
	reqOK.Header.Set("Authorization", "Bearer test-token-value-123")
	respOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatalf("POST small failed: %v", err)
	}
	defer func() { _ = respOK.Body.Close() }()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("small valid POST status = %d, want 200", respOK.StatusCode)
	}
}

func unixHTTPClient(sockPath string) *http.Client {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func freeTCPPort(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve tcp port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type caBundle struct {
	cert *x509.Certificate
	file string
}

func generateCA(t *testing.T, cn, dir, prefix string) (caBundle, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caFile := filepath.Join(dir, prefix+".crt")
	if err := writePEM(caFile, "CERTIFICATE", der); err != nil {
		t.Fatalf("write CA pem: %v", err)
	}
	return caBundle{cert: cert, file: caFile}, priv
}

func generateLeafCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, isServer bool, dir, prefix string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &priv.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	certFile := filepath.Join(dir, prefix+".crt")
	keyFile := filepath.Join(dir, prefix+".key")
	if err := writePEM(certFile, "CERTIFICATE", der); err != nil {
		t.Fatalf("write leaf cert: %v", err)
	}
	if err := writePEM(keyFile, "EC PRIVATE KEY", keyDER); err != nil {
		t.Fatalf("write leaf key: %v", err)
	}
	return certFile, keyFile
}

func writePEM(path, typ string, der []byte) error {
	var buf bytes.Buffer
	if err := pem.Encode(&buf, &pem.Block{Type: typ, Bytes: der}); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o600)
}
