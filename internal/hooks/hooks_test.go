package hooks_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/hooks"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

func setupHookTestEnv(t *testing.T, allowCIDRs, allowHosts []string, mutateCfg func(*config.Config)) (*hooks.Service, *sandbox.Manager, *store.Store, *events.Bus, string, *bytes.Buffer, func(time.Duration)) {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", root).Run()
	})

	secretsDir := filepath.Join(root, "hook-secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretsDir, 0o700); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.DataDir = root
	cfg.Quota.Mode = "soft-du"
	cfg.BlobStore.LocalFS.Path = filepath.Join(root, "blobs")
	cfg.Hooks.SecretsDir = secretsDir
	cfg.Hooks.AllowCIDRs = allowCIDRs
	cfg.Hooks.AllowHosts = allowHosts
	cfg.Hooks.Timeout = config.Duration(5 * time.Second)
	cfg.Hooks.MaxTimeout = config.Duration(10 * time.Second)
	cfg.Hooks.BackoffBase = config.Duration(2 * time.Second)
	cfg.Hooks.MaxAttempts = 4
	if mutateCfg != nil {
		mutateCfg(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	for _, d := range []string{cfg.LayersDir(), cfg.ImagesDir(), cfg.SandboxesDir(), cfg.TmpDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ls, err := layers.NewStore(layers.Options{LayersDir: cfg.LayersDir(), TmpDir: cfg.TmpDir(), DB: st})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{ImagesDir: cfg.ImagesDir(), LayerStore: ls, DB: st})
	if err != nil {
		t.Fatal(err)
	}
	stage, err := ls.NewStage("base")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage.DiffDir, "etc_os-release"), []byte("Ubuntu 24.04\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseLayer, err := ls.Seal(ctx, stage, layers.SealInput{
		Name: "ubuntu-24.04", Version: "1.0.1", Kind: layers.KindBase,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name: "ubuntu-24.04", Version: "1.0.1", LayerDigests: []string{baseLayer.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	bus := events.NewBus(st, 500)
	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config:   cfg,
		DB:       st,
		Registry: reg,
		Bus:      bus,
	})
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	var mu sync.Mutex
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	svc, err := hooks.NewService(hooks.Options{
		DB:                     st,
		Sandboxes:              sbxMgr,
		Config:                 cfg.Hooks,
		BridgeCIDR:             cfg.Net.CIDR,
		Bus:                    bus,
		Logger:                 logger,
		Now:                    nowFn,
		DisableBackgroundRetry: true,
	})
	if err != nil {
		t.Fatalf("hooks.NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	sbxMgr.SetHookValidator(svc.ValidateSandboxHooks)

	return svc, sbxMgr, st, bus, secretsDir, &logBuf, advance
}

func writeSecretFile(t *testing.T, dir, name string, mode os.FileMode, content []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPythonHMACVectorAndReplayProtection(t *testing.T) {
	// Independent vector generated directly via Python hmac.new(..., hashlib.sha256):
	// secret = b"strata-hearth-hook-test-secret-32"
	// ts     = "1734100000"
	// raw    = {"event":"pre_start","sandbox_id":"sbx_01test","owner_id":"u_alice","name":"dev-box","username":"alice","attempt":1,"delivery_id":"dlv_01test","ts":1734100000}
	secret := []byte("strata-hearth-hook-test-secret-32")
	const wantRaw = `{"event":"pre_start","sandbox_id":"sbx_01test","owner_id":"u_alice","name":"dev-box","username":"alice","attempt":1,"delivery_id":"dlv_01test","ts":1734100000}`
	const wantSig = "sha256=b672544d0db23300ae41b8c979e1467d0e29e4d3bf3448982430bc34851968a6"

	payload := hooks.Payload{
		Event:      hooks.EventPreStart,
		SandboxID:  "sbx_01test",
		OwnerID:    "u_alice",
		Name:       "dev-box",
		Username:   "alice",
		Attempt:    1,
		DeliveryID: "dlv_01test",
		TS:         1734100000,
	}
	raw, tsHdr, sigHdr, err := hooks.MarshalAndSign(secret, payload)
	if err != nil {
		t.Fatalf("MarshalAndSign: %v", err)
	}
	if string(raw) != wantRaw {
		t.Fatalf("raw body = %s, want %s", raw, wantRaw)
	}
	if tsHdr != "1734100000" {
		t.Fatalf("timestamp = %q, want 1734100000", tsHdr)
	}
	if sigHdr != wantSig {
		t.Fatalf("signature = %q, want %q (Python vector)", sigHdr, wantSig)
	}

	now := time.Unix(1734100050, 0).UTC()
	guard := hooks.NewReplayGuard(hooks.DefaultMaxSkew, 10*time.Minute)
	got, err := guard.VerifyAndRecord(secret, tsHdr, sigHdr, raw, now)
	if err != nil {
		t.Fatalf("VerifyAndRecord: %v", err)
	}
	if got != payload {
		t.Fatalf("decoded payload = %+v, want %+v", got, payload)
	}

	// Replay with same delivery_id MUST be rejected.
	if _, err := guard.VerifyAndRecord(secret, tsHdr, sigHdr, raw, now.Add(time.Second)); !errors.Is(err, hooks.ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// Timestamp skew > 5 minutes (both old and far future) MUST be rejected.
	if err := hooks.VerifySignature(secret, tsHdr, sigHdr, raw, now.Add(6*time.Minute), hooks.DefaultMaxSkew); !errors.Is(err, hooks.ErrTimestampSkew) {
		t.Fatalf("expected ErrTimestampSkew for stale ts, got %v", err)
	}
	if err := hooks.VerifySignature(secret, tsHdr, sigHdr, raw, time.Unix(1734100000-301, 0).UTC(), hooks.DefaultMaxSkew); !errors.Is(err, hooks.ErrTimestampSkew) {
		t.Fatalf("expected ErrTimestampSkew for future ts, got %v", err)
	}

	// Tampered body or wrong secret MUST be rejected.
	if err := hooks.VerifySignature(secret, tsHdr, sigHdr, []byte(strings.Replace(wantRaw, "alice", "mallory", 1)), now, hooks.DefaultMaxSkew); !errors.Is(err, hooks.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for body tamper, got %v", err)
	}
	if err := hooks.VerifySignature([]byte("wrong-secret-key-0000000000000"), tsHdr, sigHdr, raw, now, hooks.DefaultMaxSkew); !errors.Is(err, hooks.ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for wrong secret, got %v", err)
	}
}

func TestSecretFileValidationAndZeroLeakage(t *testing.T) {
	secretsDir := t.TempDir()
	if err := os.Chmod(secretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(t.TempDir(), "escape.key")
	if err := os.WriteFile(outsideFile, []byte("secret-value-over-16-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}

	validSecret := []byte("top-secret-hmac-value-never-leak-me-12345")
	writeSecretFile(t, secretsDir, "good.key", 0o600, validSecret)

	// Valid relative and absolute-within-dir secret refs succeed.
	sec, err := hooks.LoadSecret(secretsDir, "good.key")
	if err != nil {
		t.Fatalf("LoadSecret good.key: %v", err)
	}
	if string(sec) != string(validSecret) {
		t.Fatalf("secret mismatch")
	}
	// SecretBytes must NEVER leak via formatting or JSON.
	if strings.Contains(fmt.Sprintf("%v %+v %#v %s", sec, sec, sec, string(sec[:0])), string(validSecret)) {
		t.Fatalf("SecretBytes Format/String leaked secret")
	}
	secJSON, _ := json.Marshal(sec)
	if strings.Contains(string(secJSON), string(validSecret)) {
		t.Fatalf("SecretBytes JSON leaked secret: %s", secJSON)
	}
	sec.Clear()

	// Traversal & symlink attacks MUST fail.
	if err := hooks.ValidateSecretFile(secretsDir, "../escape.key"); !errors.Is(err, hooks.ErrInvalidSecretRef) {
		t.Fatalf("expected ErrInvalidSecretRef for .. traversal, got %v", err)
	}
	if err := hooks.ValidateSecretFile(secretsDir, outsideFile); !errors.Is(err, hooks.ErrInvalidSecretRef) {
		t.Fatalf("expected ErrInvalidSecretRef for outside abs path, got %v", err)
	}
	symPath := filepath.Join(secretsDir, "sym.key")
	if err := os.Symlink(outsideFile, symPath); err != nil {
		t.Fatal(err)
	}
	if err := hooks.ValidateSecretFile(secretsDir, "sym.key"); !errors.Is(err, hooks.ErrInvalidSecretRef) {
		t.Fatalf("expected ErrInvalidSecretRef for symlink, got %v", err)
	}

	// Non-0600 permissions MUST fail.
	for _, m := range []os.FileMode{0o644, 0o640, 0o400, 0o700, 0o660} {
		name := fmt.Sprintf("mode-%04o.key", m)
		writeSecretFile(t, secretsDir, name, m, validSecret)
		if err := hooks.ValidateSecretFile(secretsDir, name); !errors.Is(err, hooks.ErrInvalidSecretRef) {
			t.Fatalf("mode %04o unexpectedly accepted: %v", m, err)
		}
	}

	// Short / empty secret MUST fail.
	writeSecretFile(t, secretsDir, "short.key", 0o600, []byte("short"))
	if err := hooks.ValidateSecretFile(secretsDir, "short.key"); !errors.Is(err, hooks.ErrInvalidSecretRef) {
		t.Fatalf("short secret unexpectedly accepted: %v", err)
	}

	// Group/world-writable secrets_dir MUST fail.
	badDir := filepath.Join(t.TempDir(), "wide-dir")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(badDir, 0o777)
	writeSecretFile(t, badDir, "good.key", 0o600, validSecret)
	if err := hooks.ValidateSecretFile(badDir, "good.key"); !errors.Is(err, hooks.ErrInvalidSecretRef) {
		t.Fatalf("world-writable secrets_dir unexpectedly accepted: %v", err)
	}

	// Full delivery leak check across logs, DB tables (hook_deliveries, audit, events), errors, and Sandbox JSON.
	svc, sbxMgr, st, _, secDir, logBuf, _ := setupHookTestEnv(t, []string{"127.0.0.1/32"}, nil, nil)
	const canary = "canary-webhook-secret-9f8e7d6c5b4a"
	writeSecretFile(t, secDir, "hearth.key", 0o600, []byte(canary))

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "downstream failed", http.StatusBadGateway)
	}))
	defer failSrv.Close()

	ctx := context.Background()
	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_leak",
		Name:     "leak-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Hooks: &sandbox.Hooks{
			PreStart:  failSrv.URL + "/pre",
			PostStop:  failSrv.URL + "/post",
			SecretRef: "hearth.key",
		},
	})
	if err != nil {
		t.Fatalf("Create sandbox with hooks: %v", err)
	}

	runErr := svc.RunPreStart(ctx, sb)
	if runErr == nil {
		t.Fatal("expected pre_start HTTP 502 error")
	}
	if strings.Contains(runErr.Error(), canary) {
		t.Fatalf("RunPreStart error leaked secret: %v", runErr)
	}
	if strings.Contains(logBuf.String(), canary) {
		t.Fatalf("slog output leaked secret: %s", logBuf.String())
	}
	sbJSON, _ := json.Marshal(sb)
	if strings.Contains(string(sbJSON), canary) {
		t.Fatalf("Sandbox JSON leaked secret: %s", sbJSON)
	}
	for _, query := range []string{
		`SELECT GROUP_CONCAT(last_error || '|' || hook_url, '\n') FROM hook_deliveries`,
		`SELECT GROUP_CONCAT(details_json, '\n') FROM audit`,
		`SELECT GROUP_CONCAT(payload_json, '\n') FROM events`,
	} {
		var txt string
		if err := st.DB().QueryRowContext(ctx, query).Scan(&txt); err == nil {
			if strings.Contains(txt, canary) {
				t.Fatalf("DB query %q leaked secret: %s", query, txt)
			}
		}
	}
}

type flippingResolver struct {
	mu      sync.Mutex
	answers [][]netip.Addr
	calls   int
}

func (f *flippingResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	idx := f.calls
	f.calls++
	if idx >= len(f.answers) {
		idx = len(f.answers) - 1
	}
	return f.answers[idx], nil
}

func TestSSRFMatrixAndDNSRebinding(t *testing.T) {
	pol, err := hooks.NewPolicy(hooks.PolicyOptions{
		BlockedBridgeCIDRs: []string{"10.88.0.0/16"},
		HostAddrsFunc: func() ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("203.0.113.55")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	blockedIPs := []struct {
		name string
		ip   string
	}{
		{"loopback4", "127.0.0.1"},
		{"loopback6", "::1"},
		{"rfc1918_10", "10.0.0.1"},
		{"rfc1918_172", "172.16.0.1"},
		{"rfc1918_192", "192.168.1.1"},
		{"metadata", "169.254.169.254"},
		{"linklocal6", "fe80::1"},
		{"cgnat", "100.64.0.1"},
		{"v4mapped_10", "::ffff:10.0.0.1"},
		{"v4mapped_loopback", "::ffff:127.0.0.1"},
		{"v4mapped_metadata", "::ffff:169.254.169.254"},
		{"6to4_private_10", "2002:0a00:0001::1"},
		{"6to4_metadata", "2002:a9fe:a9fe::1"},
		{"nat64_private_10", "64:ff9b::10.0.0.1"},
		{"nat64_metadata", "64:ff9b::169.254.169.254"},
		{"unspecified4", "0.0.0.0"},
		{"unspecified6", "::"},
		{"multicast4", "224.0.0.1"},
		{"multicast6", "ff02::1"},
		{"strata_bridge", "10.88.0.1"},
		{"host_mgmt_ip", "203.0.113.55"},
	}
	for _, tc := range blockedIPs {
		t.Run("ip_"+tc.name, func(t *testing.T) {
			addr := netip.MustParseAddr(tc.ip)
			if err := pol.CheckIP("hook.example", addr); !errors.Is(err, hooks.ErrSSRFBlocked) {
				t.Fatalf("CheckIP(%s) = %v, want ErrSSRFBlocked", tc.ip, err)
			}
		})
	}

	// Public global IP MUST pass CheckIP.
	if err := pol.CheckIP("hook.example", netip.MustParseAddr("93.184.216.34")); err != nil {
		t.Fatalf("public IP unexpectedly blocked: %v", err)
	}

	// Bad URL schemes / userinfo MUST fail.
	for _, u := range []string{
		"http://93.184.216.34/hook",
		"http://hook.example/hook",
		"ftp://93.184.216.34/hook",
		"file:///etc/passwd",
		"https://user:pass@93.184.216.34/hook",
		"https://127.0.0.1:8443/hook",
		"https://[::ffff:10.0.0.1]/hook",
		"https://169.254.169.254/latest/meta-data",
	} {
		if _, err := pol.ValidateURL(u); err == nil {
			t.Fatalf("ValidateURL(%q) unexpectedly succeeded", u)
		}
	}

	// DNS rebinding: first resolution sees public IP (or passes ValidateURL), then resolver flips to 127.0.0.1 at dial time.
	var dialedLocal atomic.Bool
	trapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dialedLocal.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer trapSrv.Close()
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(trapSrv.URL, "http://"))

	rebindRes := &flippingResolver{
		answers: [][]netip.Addr{
			{netip.MustParseAddr("93.184.216.34")},
			{netip.MustParseAddr("127.0.0.1")},
		},
	}
	polRebind, err := hooks.NewPolicy(hooks.PolicyOptions{
		AllowHosts:     []string{},
		Resolver:       rebindRes,
		OverallTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Simulate initial lookup returning public IP (lookup #1), then HTTP dial hits lookup #2 returning 127.0.0.1.
	ips1, _ := rebindRes.LookupNetIP(context.Background(), "ip", "rebind.example")
	if err := polRebind.CheckIP("rebind.example", ips1[0]); err != nil {
		t.Fatalf("initial public resolution should pass: %v", err)
	}
	rebindClient := polRebind.NewHTTPClient()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://rebind.example:"+port+"/hook", strings.NewReader(`{}`))
	if resp, err := rebindClient.Do(req); !errors.Is(err, hooks.ErrSSRFBlocked) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("DNS rebinding to 127.0.0.1 expected ErrSSRFBlocked, got %v", err)
	} else if resp != nil {
		_ = resp.Body.Close()
	}
	if dialedLocal.Load() {
		t.Fatalf("rebound connection actually reached local trap server")
	}

	// Explicit allow_hosts allows HTTP scheme cleanly for allow-listed host, while STILL blocking 169.254.169.254.
	polAllowHost, err := hooks.NewPolicy(hooks.PolicyOptions{
		AllowHosts: []string{"rebind-local.example"},
		Resolver: &flippingResolver{answers: [][]netip.Addr{
			{netip.MustParseAddr("169.254.169.254")},
		}},
		OverallTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	reqMeta, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://rebind-local.example/hook", strings.NewReader(`{}`))
	if resp, err := polAllowHost.NewHTTPClient().Do(reqMeta); !errors.Is(err, hooks.ErrSSRFBlocked) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("hostname in allow_hosts resolving to 169.254.169.254 MUST still fail, got %v", err)
	} else if resp != nil {
		_ = resp.Body.Close()
	}
}

func TestHTTPDefenseRedirectsOversizeSlowLorisAndTLSCA(t *testing.T) {
	ctx := context.Background()

	// Generate temporary self-signed CA + server cert for 127.0.0.1 / localhost to test TLS CA verification.
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Strata Hook Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	srvKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caTmpl, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}

	var mode atomic.Value
	mode.Store("ok")
	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load().(string) {
		case "redirect":
			http.Redirect(w, r, "http://127.0.0.1:9/internal", http.StatusFound)
		case "oversize":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), 4096))
		case "slowloris":
			time.Sleep(800 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	httpsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	// 1. Without CAFile, TLS fails verification against untrusted self-signed CA.
	svcNoCA, sbxMgrNoCA, _, _, secDirNoCA, _, _ := setupHookTestEnv(t, []string{"127.0.0.1/32"}, nil, nil)
	writeSecretFile(t, secDirNoCA, "k.key", 0o600, []byte("hook-secret-1234567890"))
	sbNoCA, err := sbxMgrNoCA.Create(ctx, sandbox.CreateRequest{
		OwnerID: "u_tls", Name: "tls-box", Username: "alice", Image: "ubuntu-24.04@1.0.1",
		Hooks: &sandbox.Hooks{PreStart: httpsSrv.URL + "/h", SecretRef: "k.key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svcNoCA.RunPreStart(ctx, sbNoCA); err == nil {
		t.Fatalf("expected TLS verification error without CAFile")
	}

	// 2. With CAFile, HTTPS works; redirect/oversize/slowloris all fail safely.
	svc, sbxMgr, _, _, secDir, _, _ := setupHookTestEnv(t, []string{"127.0.0.1/32"}, nil, func(c *config.Config) {
		c.Hooks.CAFile = caFile
		c.Hooks.MaxResponseBytes = 1024
		c.Hooks.Timeout = config.Duration(300 * time.Millisecond)
	})
	writeSecretFile(t, secDir, "k.key", 0o600, []byte("hook-secret-1234567890"))
	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID: "u_tls2", Name: "tls-box2", Username: "alice", Image: "ubuntu-24.04@1.0.1",
		Hooks: &sandbox.Hooks{PreStart: httpsSrv.URL + "/h", SecretRef: "k.key"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.RunPreStart(ctx, sb); err != nil {
		t.Fatalf("HTTPS pre_start with CAFile failed: %v", err)
	}
	mode.Store("redirect")
	if err := svc.RunPreStart(ctx, sb); !errors.Is(err, hooks.ErrRedirectBlocked) {
		t.Fatalf("redirect expected ErrRedirectBlocked, got %v", err)
	}
	mode.Store("oversize")
	if err := svc.RunPreStart(ctx, sb); !errors.Is(err, hooks.ErrResponseTooLarge) {
		t.Fatalf("oversize expected ErrResponseTooLarge, got %v", err)
	}
	mode.Store("slowloris")
	if err := svc.RunPreStart(ctx, sb); err == nil {
		t.Fatalf("slow-loris expected timeout error")
	}
}

func TestPostStopRetriesFakeClockAndBlocksEviction(t *testing.T) {
	ctx := context.Background()
	svc, sbxMgr, st, bus, secDir, _, advance := setupHookTestEnv(t, []string{"127.0.0.1/32"}, nil, func(c *config.Config) {
		c.Hooks.MaxAttempts = 4
		c.Hooks.BackoffBase = config.Duration(2 * time.Second)
	})
	const secret = "retry-secret-value-0000000001"
	writeSecretFile(t, secDir, "hearth.key", 0o600, []byte(secret))

	var (
		mu         sync.Mutex
		deliveries []hooks.Payload
		statusCode = http.StatusServiceUnavailable
		fakeNow    = time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	)
	advClock := func(d time.Duration) {
		mu.Lock()
		fakeNow = fakeNow.Add(d)
		mu.Unlock()
		advance(d)
	}
	_ = advClock

	hearth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		cur := fakeNow
		mu.Unlock()
		if err := hooks.VerifySignature([]byte(secret), r.Header.Get(hooks.HeaderTimestamp), r.Header.Get(hooks.HeaderSignature), raw, cur, hooks.DefaultMaxSkew); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		var p hooks.Payload
		_ = json.Unmarshal(raw, &p)
		mu.Lock()
		deliveries = append(deliveries, p)
		code := statusCode
		mu.Unlock()
		w.WriteHeader(code)
	}))
	defer hearth.Close()

	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_retry",
		Name:     "retry-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Hooks: &sandbox.Hooks{
			PostStop:  hearth.URL + "/post_stop",
			SecretRef: "hearth.key",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	dlvID, err := svc.EnqueuePostStop(ctx, sb)
	if err != nil {
		t.Fatal(err)
	}
	// Attempt 1 fails (503).
	if err := svc.DeliverOnce(ctx, sb, dlvID); err == nil {
		t.Fatalf("expected attempt 1 failure on 503")
	}
	// Eviction check MUST block immediately.
	if err := svc.EnsurePostStopReadyForEvict(ctx, sb); !errors.Is(err, hooks.ErrPostStopPending) {
		t.Fatalf("expected ErrPostStopPending, got %v", err)
	}
	if err := svc.PostStop(ctx, sb); !errors.Is(err, hooks.ErrPostStopPending) {
		t.Fatalf("PostStopHook expected ErrPostStopPending, got %v", err)
	}

	// Before backoff (2s) elapses, ProcessDueRetries must do nothing.
	advClock(1900 * time.Millisecond)
	if n, _ := svc.ProcessDueRetries(ctx); n != 0 {
		t.Fatalf("expected 0 retries before 2s backoff, got %d", n)
	}

	// At +2s -> Attempt 2 fires and still fails (next backoff = 4s).
	advClock(200 * time.Millisecond)
	if n, err := svc.ProcessDueRetries(ctx); err != nil || n != 1 {
		t.Fatalf("expected 1 retry at 2s, got n=%d err=%v", n, err)
	}
	advClock(3900 * time.Millisecond)
	if n, _ := svc.ProcessDueRetries(ctx); n != 0 {
		t.Fatalf("expected 0 retries before 4s backoff, got %d", n)
	}

	// Hearth recovers before attempt 3 -> +4s retry succeeds!
	mu.Lock()
	statusCode = http.StatusNoContent
	mu.Unlock()
	advClock(200 * time.Millisecond)
	if n, err := svc.ProcessDueRetries(ctx); err != nil || n != 1 {
		t.Fatalf("expected retry 3 at +4s, got n=%d err=%v", n, err)
	}

	// Now Eviction hook check MUST allow eviction!
	if err := svc.PostStop(ctx, sb); err != nil {
		t.Fatalf("PostStop after success failed: %v", err)
	}
	if err := svc.EnsurePostStopReadyForEvict(ctx, sb); err != nil {
		t.Fatalf("EnsurePostStopReadyForEvict after success failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(deliveries) != 3 {
		t.Fatalf("expected 3 total attempts, got %d", len(deliveries))
	}
	for i, d := range deliveries {
		if d.DeliveryID != deliveries[0].DeliveryID || d.Attempt != i+1 {
			t.Fatalf("delivery[%d] = %+v, want same delivery_id=%s attempt=%d", i, d, deliveries[0].DeliveryID, i+1)
		}
	}

	evs, err := bus.ListSince(ctx, 0, events.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var sawFailed, sawSucceeded int
	for _, ev := range evs {
		switch ev.Type {
		case events.EventHookFailed:
			sawFailed++
		case events.EventHookSucceeded:
			sawSucceeded++
		}
	}
	if sawFailed != 2 || sawSucceeded != 1 {
		t.Fatalf("events sawFailed=%d sawSucceeded=%d, want 2 and 1", sawFailed, sawSucceeded)
	}
	_ = st
}

type noopUnitDriver struct {
	mu     sync.Mutex
	states map[string]runtime.ContainerState
}

func (d *noopUnitDriver) Name() string    { return "noop" }
func (d *noopUnitDriver) Binary() string  { return "/bin/true" }
func (d *noopUnitDriver) RootDir() string { return "" }
func (d *noopUnitDriver) Create(_ context.Context, opts runtime.CreateOptions) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.states == nil {
		d.states = make(map[string]runtime.ContainerState)
	}
	d.states[opts.ContainerID] = runtime.ContainerState{ID: opts.ContainerID, Status: runtime.StatusCreated, PID: 100}
	return nil
}
func (d *noopUnitDriver) Start(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.states[id] = runtime.ContainerState{ID: id, Status: runtime.StatusRunning, PID: 100}
	return nil
}
func (d *noopUnitDriver) Exec(_ context.Context, _ runtime.ExecOptions) (runtime.ExecResult, error) {
	return runtime.ExecResult{}, nil
}
func (d *noopUnitDriver) Kill(_ context.Context, id string, _ syscall.Signal) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.states[id] = runtime.ContainerState{ID: id, Status: runtime.StatusStopped}
	return nil
}
func (d *noopUnitDriver) Delete(_ context.Context, id string, _ bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.states, id)
	return nil
}
func (d *noopUnitDriver) State(_ context.Context, id string) (*runtime.ContainerState, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	st, ok := d.states[id]
	if !ok {
		return &runtime.ContainerState{ID: id, Status: runtime.StatusStopped}, nil
	}
	cp := st
	return &cp, nil
}
func (d *noopUnitDriver) List(_ context.Context) ([]runtime.ContainerState, error) {
	return nil, nil
}

func TestSlowHookDoesNotBlockOtherSandboxesOrStatusReadsRace(t *testing.T) {
	ctx := context.Background()
	svc, sbxMgr, st, bus, secDir, _, _ := setupHookTestEnv(t, []string{"127.0.0.1/32"}, nil, func(c *config.Config) {
		c.Hooks.MaxConcurrent = 4
		c.Hooks.MaxPerSandboxPerMinute = 20
	})
	writeSecretFile(t, secDir, "hearth.key", 0o600, []byte("slow-hook-concurrency-secret-123"))

	hookEntered := make(chan struct{})
	hookRelease := make(chan struct{})
	var status atomic.Int32
	status.Store(http.StatusServiceUnavailable)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			select {
			case <-hookEntered:
			default:
				close(hookEntered)
			}
			<-hookRelease
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()

	cfg := sbxMgr // unused variable workaround if needed; rebuild overlay manager with root cfg
	_ = cfg

	dataRoot := filepath.Dir(secDir)
	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(dataRoot, "layers"),
		TmpDir:    filepath.Join(dataRoot, "tmp"),
		DB:        st,
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(dataRoot, "images"),
		LayerStore: ls,
		DB:         st,
	})
	if err != nil {
		t.Fatal(err)
	}
	ovMgr, err := overlay.NewManager(overlay.Options{Registry: reg, DB: st})
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Driver:       &noopUnitDriver{},
		Bus:          bus,
		SandboxesDir: filepath.Join(dataRoot, "sandboxes"),
		Hooks:        svc,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctrl.Close() }()

	sbSlow, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_conc",
		Name:     "slow-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Hooks: &sandbox.Hooks{
			PreStart:  srv.URL + "/slow",
			SecretRef: "hearth.key",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sbOther, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_conc",
		Name:     "fast-box",
		Username: "bob",
		Image:    "ubuntu-24.04@1.0.1",
		Hooks: &sandbox.Hooks{
			PostStop:  srv.URL + "/fast",
			SecretRef: "hearth.key",
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	startErrCh := make(chan error, 1)
	go func() {
		_, sErr := ctrl.Start(ctx, sbSlow.ID)
		startErrCh <- sErr
	}()

	select {
	case <-hookEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("slow pre_start hook never reached server")
	}

	// While sbSlow is blocked inside HTTP I/O:
	// 1. Status GET on the SAME sandbox MUST return immediately (shows starting).
	// 2. Stop/operations on ANOTHER sandbox MUST NOT block!
	doneOther := make(chan error, 1)
	go func() {
		got, gErr := sbxMgr.Get(ctx, sbSlow.ID)
		if gErr != nil {
			doneOther <- gErr
			return
		}
		if got.State != sandbox.StateStarting {
			doneOther <- fmt.Errorf("expected slow sandbox in starting state, got %s", got.State)
			return
		}
		if _, stErr := ctrl.Stop(ctx, sbOther.ID); stErr != nil {
			doneOther <- fmt.Errorf("stop other sandbox failed: %w", stErr)
			return
		}
		// Ensure sbOther post_stop failure blocks Evict.
		if _, evErr := ctrl.Evict(ctx, sbOther.ID, runtime.EvictOptions{}); !errors.Is(evErr, hooks.ErrPostStopPending) {
			doneOther <- fmt.Errorf("expected ErrPostStopPending blocking Evict, got %w", evErr)
			return
		}
		doneOther <- nil
	}()

	select {
	case err := <-doneOther:
		if err != nil {
			close(hookRelease)
			t.Fatalf("concurrent operations while slow hook hung failed: %v", err)
		}
	case <-time.After(2 * time.Second):
		close(hookRelease)
		t.Fatal("slow hook blocked unrelated sandbox operations or status GET on same sandbox!")
	}

	close(hookRelease)
	if sErr := <-startErrCh; sErr == nil {
		t.Fatal("expected failed slow pre_start hook to fail Start")
	}
	afterSlow, err := sbxMgr.Get(ctx, sbSlow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if afterSlow.State != sandbox.StateStopped {
		t.Fatalf("failed pre_start must return sandbox to stopped, got %s", afterSlow.State)
	}
}

func TestHookRateLimitAndConcurrencyCapRace(t *testing.T) {
	ctx := context.Background()
	svc, sbxMgr, _, _, secDir, _, _ := setupHookTestEnv(t, []string{"127.0.0.1/32"}, nil, func(c *config.Config) {
		c.Hooks.MaxConcurrent = 2
		c.Hooks.MaxPerSandboxPerMinute = 3
	})
	writeSecretFile(t, secDir, "cap.key", 0o600, []byte("cap-secret-1234567890abcd"))

	var curInFlight atomic.Int32
	var maxSeen atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := curInFlight.Add(1)
		for {
			prev := maxSeen.Load()
			if n <= prev || maxSeen.CompareAndSwap(prev, n) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		curInFlight.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// 1. Concurrency cap: 6 sandboxes firing in parallel must never exceed MaxConcurrent=2.
	var wg sync.WaitGroup
	for i := range 6 {
		sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
			OwnerID: "u_cap", Name: fmt.Sprintf("cap-%d", i), Username: "alice", Image: "ubuntu-24.04@1.0.1",
			Hooks: &sandbox.Hooks{PreStart: srv.URL + "/h", SecretRef: "cap.key"},
		})
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(s *sandbox.Sandbox) {
			defer wg.Done()
			if err := svc.RunPreStart(ctx, s); err != nil {
				t.Errorf("RunPreStart: %v", err)
			}
		}(sb)
	}
	wg.Wait()
	if got := maxSeen.Load(); got > 2 {
		t.Fatalf("max concurrent webhook calls = %d, exceeded MaxConcurrent=2", got)
	}

	// 2. Per-sandbox rate limit: 4th call within a minute must fail with ErrRateLimited.
	sbRate, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID: "u_rate", Name: "rate-box", Username: "alice", Image: "ubuntu-24.04@1.0.1",
		Hooks: &sandbox.Hooks{PreStart: srv.URL + "/h", SecretRef: "cap.key"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := svc.RunPreStart(ctx, sbRate); err != nil {
			t.Fatalf("attempt %d failed unexpectedly: %v", i+1, err)
		}
	}
	if err := svc.RunPreStart(ctx, sbRate); !errors.Is(err, hooks.ErrRateLimited) {
		t.Fatalf("4th call in 1m expected ErrRateLimited, got %v", err)
	}
}

func TestHooksAllowlistStartupAndReloadValidation(t *testing.T) {
	// 127.0.0.1/32 and ::1/128 MUST stay allowed for co-located Hearth receivers.
	polOK, err := hooks.NewPolicy(hooks.PolicyOptions{
		AllowCIDRs:         []string{"127.0.0.1/32", "::1/128"},
		AllowHosts:         []string{"localhost", "127.0.0.1", "::1"},
		BlockedBridgeCIDRs: []string{"10.88.0.0/16"},
	})
	if err != nil {
		t.Fatalf("expected 127.0.0.1/32 and ::1/128 allowed, got %v", err)
	}
	if _, err := polOK.ValidateURL("http://127.0.0.1:8080/hook"); err != nil {
		t.Fatalf("expected allow-listed loopback v4 allowed: %v", err)
	}
	if _, err := polOK.ValidateURL("http://[::1]:8080/hook"); err != nil {
		t.Fatalf("expected allow-listed loopback v6 allowed: %v", err)
	}

	// All prohibited CIDR overlaps MUST be refused at startup (NewPolicy) and on reload.
	badCIDRs := []string{
		"169.254.0.0/16",
		"169.254.169.254/32",
		"fe80::/10",
		"fe80::1/128",
		"100.100.100.200/32",
		"fd00:ec2::254/128",
		"224.0.0.0/4",
		"ff02::/16",
		"0.0.0.0/8",
		"0.0.0.0/1",
		"10.0.0.0/4",
		"::/16",
		"::/128",
		"100::/64",
		"10.88.0.0/16",
		"10.88.5.0/24",
		"::ffff:169.254.0.0/112",
	}
	svc, _, _, _, _, _, _ := setupHookTestEnv(t, []string{"127.0.0.1/32"}, []string{"localhost"}, nil)
	for _, bad := range badCIDRs {
		if _, pErr := hooks.NewPolicy(hooks.PolicyOptions{
			AllowCIDRs:         []string{bad},
			BlockedBridgeCIDRs: []string{"10.88.0.0/16"},
		}); pErr == nil {
			t.Errorf("NewPolicy unexpectedly accepted AllowCIDRs=%q", bad)
		}
		if rErr := svc.ReloadConfig(config.HooksConfig{AllowCIDRs: []string{bad}}, "10.88.0.0/16"); rErr == nil {
			t.Errorf("ReloadConfig unexpectedly accepted AllowCIDRs=%q", bad)
		}
	}

	for _, badHost := range []string{
		"169.254.169.254",
		"metadata.google.internal",
		"10.88.0.5",
		"fe80::1",
		"2130706433",
		"0177.0.0.1",
		"0x7f000001",
	} {
		if _, pErr := hooks.NewPolicy(hooks.PolicyOptions{
			AllowHosts:         []string{badHost},
			BlockedBridgeCIDRs: []string{"10.88.0.0/16"},
		}); pErr == nil {
			t.Errorf("NewPolicy unexpectedly accepted AllowHosts=%q", badHost)
		}
		if rErr := svc.ReloadConfig(config.HooksConfig{AllowHosts: []string{badHost}}, "10.88.0.0/16"); rErr == nil {
			t.Errorf("ReloadConfig unexpectedly accepted AllowHosts=%q", badHost)
		}
	}

	// Failed ReloadConfig must leave the prior valid policy intact; valid reload swaps it cleanly.
	if err := svc.ValidateSandboxHooks(sandbox.Hooks{PreStart: "http://127.0.0.1:8080/ok", SecretRef: "missing-ok.key"}); !errors.Is(err, sandbox.ErrInvalidSpec) {
		t.Fatalf("expected missing secret error after rejected URL check passes, got %v", err)
	}
	if err := svc.ReloadConfig(config.HooksConfig{AllowCIDRs: []string{"::1/128"}}, "10.88.0.0/16"); err != nil {
		t.Fatalf("valid ReloadConfig failed: %v", err)
	}
}

func TestHooksNonCanonicalIPSpellingsMixedAnswersAndResolverFlip(t *testing.T) {
	// 1. Decimal, octal, hex, and shorthand IPv4 spellings MUST be rejected even if allow_cidrs has 127.0.0.1/32.
	pol, err := hooks.NewPolicy(hooks.PolicyOptions{
		AllowCIDRs: []string{"127.0.0.1/32"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, rawURL := range []string{
		"http://2130706433/hook",
		"https://2852039166/hook",
		"http://0177.0.0.1/hook",
		"https://0251.0376.0251.0376/hook",
		"http://0x7f000001/hook",
		"https://0xa9fea9fe/hook",
		"https://0x7f.0.0.1/hook",
		"http://127.1/hook",
		"https://10.1/hook",
	} {
		if _, vErr := pol.ValidateURL(rawURL); !errors.Is(vErr, hooks.ErrSSRFBlocked) {
			t.Errorf("ValidateURL(%q) = %v, want ErrSSRFBlocked", rawURL, vErr)
		}
	}

	// 2. Mixed A/AAAA DNS response where ANY returned address is blocked MUST fail before dialing.
	mixedCases := []struct {
		name string
		ips  []netip.Addr
	}{
		{"public_then_loopback", []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}},
		{"loopback_then_public", []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("93.184.216.34")}},
		{"public_then_v6_linklocal", []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("fe80::1")}},
		{"public_then_metadata", []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")}},
	}
	for _, tc := range mixedCases {
		t.Run(tc.name, func(t *testing.T) {
			pMixed, pErr := hooks.NewPolicy(hooks.PolicyOptions{
				Resolver: &flippingResolver{answers: [][]netip.Addr{tc.ips}},
				HostAddrsFunc: func() ([]netip.Addr, error) {
					return nil, nil
				},
				OverallTimeout: 2 * time.Second,
			})
			if pErr != nil {
				t.Fatal(pErr)
			}
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://mixed.example/hook", strings.NewReader(`{}`))
			if resp, dErr := pMixed.NewHTTPClient().Do(req); !errors.Is(dErr, hooks.ErrSSRFBlocked) {
				if resp != nil {
					_ = resp.Body.Close()
				}
				t.Fatalf("%s: expected ErrSSRFBlocked, got %v", tc.name, dErr)
			}
		})
	}

	// 3. Validation-vs-dial DNS flip: initial check sees public IP, dial resolution flips to private/v6 link-local.
	flipRes := &flippingResolver{
		answers: [][]netip.Addr{
			{netip.MustParseAddr("93.184.216.34")},
			{netip.MustParseAddr("fe80::1")},
		},
	}
	polFlip, err := hooks.NewPolicy(hooks.PolicyOptions{
		Resolver:       flipRes,
		HostAddrsFunc:  func() ([]netip.Addr, error) { return nil, nil },
		OverallTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, vErr := polFlip.ValidateURL("https://flip.example/hook"); vErr != nil {
		t.Fatalf("ValidateURL unexpected fail: %v", vErr)
	}
	firstIPs, _ := flipRes.LookupNetIP(context.Background(), "ip", "flip.example")
	if cErr := polFlip.CheckIP("flip.example", firstIPs[0]); cErr != nil {
		t.Fatalf("validation lookup failed unexpectedly: %v", cErr)
	}
	reqFlip, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://flip.example/hook", strings.NewReader(`{}`))
	if resp, dErr := polFlip.NewHTTPClient().Do(reqFlip); !errors.Is(dErr, hooks.ErrSSRFBlocked) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("dial-time flip to fe80::1 expected ErrSSRFBlocked, got %v", dErr)
	}
}
