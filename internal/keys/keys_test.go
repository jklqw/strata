package keys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustHex32(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != KeySize {
		t.Fatalf("invalid 32-byte hex %q: err=%v len=%d", s, err, len(b))
	}
	return b
}

func writeTestMasterKey(t *testing.T, dir, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatalf("write master key: %v", err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatalf("chmod master key: %v", err)
	}
	return p
}

func TestKnownAnswerVectors(t *testing.T) {
	t.Parallel()
	master := mustHex32(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")

	ownerK1, err := DeriveOwnerKey(master, "u_alice", 1)
	if err != nil {
		t.Fatalf("DeriveOwnerKey: %v", err)
	}
	wantOwner1 := mustHex32(t, "bbc7923d1ae46ec760cca35e669984369617aafb30c473334d4232ed8d68a922")
	if !bytes.Equal(ownerK1.raw[:], wantOwner1) {
		t.Fatalf("owner_v1 mismatch: got %x want %x", ownerK1.raw[:], wantOwner1)
	}

	dir := t.TempDir()
	keyPath := writeTestMasterKey(t, dir, "master.key", master, 0o600)
	lp, err := NewLocalProvider(keyPath)
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}
	defer func() { _ = lp.Close() }()

	cases := []struct {
		purpose Purpose
		ver     uint32
		wantHex string
	}{
		{PurposeEnc, 1, "2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840"},
		{PurposeID, 1, "c1a967a45759a93e797b5b9d23506a6fc735431e353114c3ce4330160cb95175"},
		{PurposeManifest, 1, "3c22f505a712ab8b486531033e985116c7cab6c5d5130cdb9a985ceba52e691c"},
		{PurposeIndex, 1, "84f611b9d5f8c63adca0d952e2f144a743eb68840fb59a1e405d63737dda745c"},
		{PurposeEnc, 2, "778f79e707a56f9f1c2be80cc290a3280dbc959639104f0ac9e553e076de691d"},
	}

	for _, tc := range cases {
		dk, err := lp.GetOwnerKey(t.Context(), "u_alice", tc.purpose, tc.ver)
		if err != nil {
			t.Fatalf("GetOwnerKey(%s, v%d): %v", tc.purpose, tc.ver, err)
		}
		want := mustHex32(t, tc.wantHex)
		if !bytes.Equal(dk.Key.raw[:], want) {
			t.Fatalf("vector mismatch (%s, v%d): got %x want %x", tc.purpose, tc.ver, dk.Key.raw[:], want)
		}
		if dk.KeyVersion != tc.ver {
			t.Fatalf("unexpected key version: got %d want %d", dk.KeyVersion, tc.ver)
		}
		if tc.ver == 1 && dk.KeyID != "loc-v1-1758a8c3d896daef05cadaa5" {
			t.Fatalf("key_id mismatch: got %q", dk.KeyID)
		}
		if strings.Contains(dk.KeyID, hex.EncodeToString(master)) || strings.Contains(dk.KeyID, tc.wantHex) {
			t.Fatalf("key_id must not contain key material")
		}
	}

	// keyVersion == 0 defaults to 1.
	dk0, err := lp.GetOwnerKey(t.Context(), "u_alice", PurposeEnc, 0)
	if err != nil {
		t.Fatalf("GetOwnerKey(v0): %v", err)
	}
	if dk0.KeyVersion != 1 || !dk0.Key.Equal(func() SecretKey {
		sk, _ := SecretKeyFromBytes(mustHex32(t, "2a4a81dce8b9b25a213d69f3785123f04b0ce9e6bfc94b7bfd8b77ca1c3ea840"))
		return sk
	}()) {
		t.Fatalf("keyVersion=0 did not resolve to version 1")
	}
}

func TestDomainSeparationAndAmbiguityPrevention(t *testing.T) {
	t.Parallel()
	master := mustHex32(t, "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f")
	dir := t.TempDir()
	lp, err := NewLocalProvider(writeTestMasterKey(t, dir, "master.key", master, 0o600))
	if err != nil {
		t.Fatalf("NewLocalProvider: %v", err)
	}
	defer func() { _ = lp.Close() }()

	// Length-prefixing prevents "a"+"bc" == "ab"+"c" ambiguity.
	lp1 := encodeLenPrefixed([]byte("a"), []byte("bc"))
	lp2 := encodeLenPrefixed([]byte("ab"), []byte("c"))
	if bytes.Equal(lp1, lp2) {
		t.Fatalf("length-prefixed encoding collided: %x", lp1)
	}

	purposes := []Purpose{PurposeEnc, PurposeID, PurposeManifest, PurposeIndex}
	seen := make(map[string]string)
	for _, owner := range []string{"u_alice", "u_bob", "a", "ab"} {
		for _, ver := range []uint32{1, 2} {
			for _, p := range purposes {
				dk, err := lp.GetOwnerKey(t.Context(), owner, p, ver)
				if err != nil {
					t.Fatalf("GetOwnerKey(%s, %s, %d): %v", owner, p, ver, err)
				}
				kHex := hex.EncodeToString(dk.Key.raw[:])
				desc := fmt.Sprintf("%s/%s/v%d", owner, p, ver)
				if prev, dup := seen[kHex]; dup {
					t.Fatalf("key collision between %s and %s", prev, desc)
				}
				seen[kHex] = desc
			}
		}
	}
}

func TestValidateOwnerIDHostileInputs(t *testing.T) {
	t.Parallel()
	valid := []string{"u_1", "alice", "User-123.org_a", "a", strings.Repeat("x", 128)}
	for _, id := range valid {
		if err := ValidateOwnerID(id); err != nil {
			t.Errorf("expected valid owner_id %q: %v", id, err)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"a..b",
		"../etc",
		"u/alice",
		`u\alice`,
		"u\x00alice",
		"u alice",
		"u\talice",
		"u\nalice",
		"-alice",
		".alice",
		"_alice",
		"u:alice",
		"café",
		strings.Repeat("x", 129),
	}
	for _, id := range invalid {
		if err := ValidateOwnerID(id); !errors.Is(err, ErrInvalidOwnerID) {
			t.Errorf("expected ErrInvalidOwnerID for %q, got %v", id, err)
		}
	}
}

func TestLocalProviderFileValidationAndZeroize(t *testing.T) {
	t.Parallel()
	master := mustHex32(t, "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
	dir := t.TempDir()

	// Missing file.
	if _, err := NewLocalProvider(filepath.Join(dir, "missing.key")); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("expected ErrInvalidKeyFile for missing file, got %v", err)
	}

	// Directory instead of file.
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLocalProvider(subDir); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("expected ErrInvalidKeyFile for dir, got %v", err)
	}

	// Bad permissions.
	for _, mode := range []os.FileMode{0o644, 0o640, 0o400, 0o700, 0o666} {
		p := writeTestMasterKey(t, dir, fmt.Sprintf("bad-%04o.key", mode), master, mode)
		if _, err := NewLocalProvider(p); !errors.Is(err, ErrInvalidKeyFile) {
			t.Fatalf("expected ErrInvalidKeyFile for mode %04o, got %v", mode, err)
		}
	}

	// Symlink to valid 0600 file.
	validPath := writeTestMasterKey(t, dir, "valid.key", master, 0o600)
	symPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(validPath, symPath); err != nil {
		t.Fatal(err)
	}
	if _, err := NewLocalProvider(symPath); !errors.Is(err, ErrInvalidKeyFile) {
		t.Fatalf("expected ErrInvalidKeyFile for symlink, got %v", err)
	}

	// Wrong lengths.
	for _, n := range []int{0, 31, 33} {
		p := writeTestMasterKey(t, dir, fmt.Sprintf("len-%d.key", n), bytes.Repeat([]byte{0x42}, n), 0o600)
		if _, err := NewLocalProvider(p); !errors.Is(err, ErrInvalidKeyMaterial) {
			t.Fatalf("expected ErrInvalidKeyMaterial for length %d, got %v", n, err)
		}
	}

	// All-zero key rejected.
	zeroPath := writeTestMasterKey(t, dir, "zero.key", make([]byte, KeySize), 0o600)
	if _, err := NewLocalProvider(zeroPath); !errors.Is(err, ErrInvalidKeyMaterial) {
		t.Fatalf("expected ErrInvalidKeyMaterial for all-zero key, got %v", err)
	}

	// Close zeroizes master key and blocks subsequent calls.
	lp, err := NewLocalProvider(validPath)
	if err != nil {
		t.Fatalf("NewLocalProvider(valid): %v", err)
	}
	dk, err := lp.GetOwnerKey(t.Context(), "u_alice", PurposeEnc, 1)
	if err != nil {
		t.Fatalf("GetOwnerKey: %v", err)
	}
	var exposedCopy [KeySize]byte
	if err := dk.Key.Expose(func(k []byte) error {
		copy(exposedCopy[:], k)
		return nil
	}); err != nil {
		t.Fatalf("Expose: %v", err)
	}
	if isAllZero(exposedCopy[:]) {
		t.Fatalf("derived key unexpectedly all zero")
	}
	dk.Zeroize()
	if !isAllZero(dk.Key.raw[:]) {
		t.Fatalf("DerivedKey.Zeroize did not wipe key bytes")
	}

	if err := lp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !isAllZero(lp.master.raw[:]) {
		t.Fatalf("LocalProvider.Close did not zeroize master key")
	}
	if _, err := lp.GetOwnerKey(t.Context(), "u_alice", PurposeEnc, 1); !errors.Is(err, ErrProviderClosed) {
		t.Fatalf("expected ErrProviderClosed after Close, got %v", err)
	}
}

func TestSecretKeyNoLeakage(t *testing.T) {
	t.Parallel()
	secretRaw := mustHex32(t, "fe21ca9834bd7612ef0192837465abccddaa11223344556677889900aabbccdd")
	secretHex := hex.EncodeToString(secretRaw)
	secretB64 := base64.StdEncoding.EncodeToString(secretRaw)

	sk, err := SecretKeyFromBytes(secretRaw)
	if err != nil {
		t.Fatalf("SecretKeyFromBytes: %v", err)
	}
	dk := DerivedKey{
		Key:        sk,
		KeyID:      "loc-v1-test",
		KeyVersion: 1,
		OwnerID:    "u_alice",
		Purpose:    PurposeEnc,
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	logger.Info("derived", slog.Any("dk", dk), slog.Any("sk", sk))

	jsonDK, err := json.Marshal(dk)
	if err != nil {
		t.Fatalf("json.Marshal(dk): %v", err)
	}
	if _, err := json.Marshal(sk); err == nil {
		t.Fatalf("expected json.Marshal(SecretKey) to fail")
	}
	if _, err := sk.MarshalText(); err == nil {
		t.Fatalf("expected SecretKey.MarshalText to fail")
	}

	candidates := []string{
		fmt.Sprintf("%v", dk),
		fmt.Sprintf("%+v", dk),
		fmt.Sprintf("%#v", dk),
		fmt.Sprintf("%s", dk),
		fmt.Sprintf("%q", dk),
		fmt.Sprintf("%x", dk),
		fmt.Sprintf("%v", sk),
		fmt.Sprintf("%+v", sk),
		fmt.Sprintf("%#v", sk),
		fmt.Sprintf("%s", sk),
		fmt.Sprintf("%q", sk),
		fmt.Sprintf("%x", sk),
		logBuf.String(),
		string(jsonDK),
	}

	for i, s := range candidates {
		if strings.Contains(s, secretHex) || strings.Contains(s, secretB64) || strings.Contains(s, string(secretRaw)) {
			t.Fatalf("candidate %d leaked key material: %s", i, s)
		}
		if !strings.Contains(s, redactedString) && i != len(candidates)-1 {
			t.Fatalf("candidate %d missing [REDACTED]: %s", i, s)
		}
	}
	if strings.Contains(string(jsonDK), secretHex) || strings.Contains(string(jsonDK), secretB64) {
		t.Fatalf("JSON marshaled DerivedKey leaked key material: %s", jsonDK)
	}
}

func TestHTTPProviderContractAndCache(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "bearer.token")
	const expectedToken = "test-hearth-token-0123456789"
	if err := os.WriteFile(tokenFile, []byte(expectedToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ownerSecretV1 := mustHex32(t, "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff")
	ownerSecretV2 := mustHex32(t, "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100")

	var calls atomic.Int32
	var mu sync.Mutex
	failTransient := 0
	serverMode := "ok"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/keys:derive" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+expectedToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		mu.Lock()
		mode := serverMode
		if failTransient > 0 {
			failTransient--
			mu.Unlock()
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		mu.Unlock()

		var req struct {
			OwnerID    string  `json:"owner_id"`
			Purpose    string  `json:"purpose"`
			KeyVersion *uint32 `json:"key_version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if req.Purpose != "owner" {
			http.Error(w, "unexpected purpose", http.StatusBadRequest)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "ok":
			ver := uint32(1)
			raw := ownerSecretV1
			kid := "hearth-k-v1"
			if req.KeyVersion != nil && *req.KeyVersion == 2 {
				ver = 2
				raw = ownerSecretV2
				kid = "hearth-k-v2"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key_id":      kid,
				"key_version": ver,
				"key":         base64.StdEncoding.EncodeToString(raw),
			})
		case "bad_len":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key_id":      "hearth-k-v1",
				"key_version": 1,
				"key":         base64.StdEncoding.EncodeToString(ownerSecretV1[:16]),
			})
		case "bad_json":
			_, _ = w.Write([]byte(`{"key_id":`))
		case "bad_kid":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key_id":      "../evil",
				"key_version": 1,
				"key":         base64.StdEncoding.EncodeToString(ownerSecretV1),
			})
		case "bad_ver_zero":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key_id":      "hearth-k-v0",
				"key_version": 0,
				"key":         base64.StdEncoding.EncodeToString(ownerSecretV1),
			})
		case "wrong_ver":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"key_id":      "hearth-k-v9",
				"key_version": 9,
				"key":         base64.StdEncoding.EncodeToString(ownerSecretV1),
			})
		case "oversize":
			_, _ = w.Write(bytes.Repeat([]byte("a"), int(maxKeyResponseBytes)+10))
		case "forbidden":
			http.Error(w, "forbidden", http.StatusForbidden)
		}
	}))
	defer srv.Close()

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	now := time.Unix(1700000000, 0)
	var nowMu sync.Mutex
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	hp, err := NewHTTPProvider(HTTPConfig{
		URL:            srv.URL,
		TokenFile:      tokenFile,
		CAPEM:          caPEM,
		Timeout:        2 * time.Second,
		CacheTTL:       30 * time.Second,
		MaxRetries:     2,
		RetryBaseDelay: 5 * time.Millisecond,
		Now:            nowFn,
	})
	if err != nil {
		t.Fatalf("NewHTTPProvider: %v", err)
	}
	defer func() { _ = hp.Close() }()

	// First call fetches from server; subsequent calls within TTL hit memory cache.
	dkEnc, err := hp.GetOwnerKey(t.Context(), "u_alice", PurposeEnc, 0)
	if err != nil {
		t.Fatalf("GetOwnerKey(enc): %v", err)
	}
	dkID, err := hp.GetOwnerKey(t.Context(), "u_alice", PurposeID, 0)
	if err != nil {
		t.Fatalf("GetOwnerKey(id): %v", err)
	}
	dkV1Explicit, err := hp.GetOwnerKey(t.Context(), "u_alice", PurposeManifest, 1)
	if err != nil {
		t.Fatalf("GetOwnerKey(manifest, v1): %v", err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected 1 HTTP call (cached owner key), got %d", got)
	}
	wantEnc, _ := DerivePurposeKey(ownerSecretV1, "u_alice", PurposeEnc, 1)
	if !dkEnc.Key.Equal(wantEnc) || dkEnc.KeyID != "hearth-k-v1" || dkEnc.KeyVersion != 1 {
		t.Fatalf("HTTP derived enc key mismatch")
	}
	if dkID.Key.Equal(dkEnc.Key) || dkV1Explicit.Key.Equal(dkEnc.Key) {
		t.Fatalf("purpose keys failed domain separation")
	}

	// Expire cache TTL -> verify old cache entry is zeroized and new HTTP call happens.
	hp.mu.Lock()
	cachedEntry := hp.cache[cacheKey{ownerID: "u_alice", reqVersion: 0}]
	hp.mu.Unlock()
	nowMu.Lock()
	now = now.Add(31 * time.Second)
	nowMu.Unlock()

	if _, err := hp.GetOwnerKey(t.Context(), "u_alice", PurposeEnc, 0); err != nil {
		t.Fatalf("GetOwnerKey after TTL: %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2nd HTTP call after TTL expiry, got %d", got)
	}
	if !isAllZero(cachedEntry.ownerKey.raw[:]) {
		t.Fatalf("expired cache entry was not zeroized")
	}

	// Transient 503 retries and succeeds.
	mu.Lock()
	failTransient = 2
	mu.Unlock()
	dkV2, err := hp.GetOwnerKey(t.Context(), "u_alice", PurposeEnc, 2)
	if err != nil {
		t.Fatalf("expected retry success for v2: %v", err)
	}
	if dkV2.KeyVersion != 2 || dkV2.KeyID != "hearth-k-v2" {
		t.Fatalf("unexpected v2 metadata: %+v", dkV2)
	}

	// Non-retryable 403 does not retry.
	before403 := calls.Load()
	mu.Lock()
	serverMode = "forbidden"
	mu.Unlock()
	if _, err := hp.GetOwnerKey(t.Context(), "u_bob", PurposeEnc, 1); !errors.Is(err, ErrRemoteKey) {
		t.Fatalf("expected ErrRemoteKey on 403, got %v", err)
	}
	if calls.Load()-before403 != 1 {
		t.Fatalf("expected zero retries on 403, got %d calls", calls.Load()-before403)
	}

	// Malformed/invalid server responses rejected without caching.
	for _, tc := range []struct {
		mode    string
		reqVer  uint32
		wantErr error
	}{
		{"bad_len", 1, ErrInvalidKeyMaterial},
		{"bad_json", 1, ErrRemoteKey},
		{"bad_kid", 1, ErrInvalidKeyMaterial},
		{"bad_ver_zero", 1, ErrInvalidKeyVersion},
		{"wrong_ver", 2, ErrInvalidKeyVersion},
		{"oversize", 1, ErrRemoteKey},
	} {
		mu.Lock()
		serverMode = tc.mode
		mu.Unlock()
		_, err := hp.GetOwnerKey(t.Context(), "u_bad", PurposeEnc, tc.reqVer)
		if !errors.Is(err, tc.wantErr) {
			t.Fatalf("mode %s: got %v, want %v", tc.mode, err, tc.wantErr)
		}
	}

	// Close zeroizes all remaining cache entries and bearer token.
	hp.mu.Lock()
	remaining := make([]*cacheEntry, 0, len(hp.cache))
	for _, e := range hp.cache {
		remaining = append(remaining, e)
	}
	hp.mu.Unlock()
	if err := hp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for i, e := range remaining {
		if !isAllZero(e.ownerKey.raw[:]) {
			t.Fatalf("remaining cache entry %d not zeroized on Close", i)
		}
	}
}

func TestHTTPProviderMTLSRedirectTimeoutAndRace(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Generate self-signed CA + client cert for mTLS test.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "strata-test-ca"},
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
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, _ := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)

	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "stratad-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, _ := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)

	caPath := filepath.Join(dir, "ca.pem")
	cliCertPath := filepath.Join(dir, "client.pem")
	cliKeyPath := filepath.Join(dir, "client.key")
	_ = os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600)
	_ = os.WriteFile(cliCertPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0o600)
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	_ = os.WriteFile(cliKeyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o600)

	secret := mustHex32(t, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			http.Error(w, "client cert required", http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("slow") == "1" {
			time.Sleep(150 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key_id":      "mtls-v1",
			"key_version": 1,
			"key":         base64.StdEncoding.EncodeToString(secret),
		})
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientCAs:  caPool,
		ClientAuth: tls.RequireAndVerifyClientCert,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{srvDER},
			PrivateKey:  srvKey,
		}},
	}
	srv.StartTLS()
	defer srv.Close()

	// Refuses plain HTTP by default.
	if _, err := NewHTTPProvider(HTTPConfig{URL: "http://127.0.0.1:8080", TokenFile: caPath}); !errors.Is(err, ErrRemoteKey) {
		t.Fatalf("expected ErrRemoteKey for http://, got %v", err)
	}

	// Refuses untrusted server cert when CA is omitted.
	noCA, err := NewHTTPProvider(HTTPConfig{
		URL:        srv.URL,
		ClientCert: cliCertPath,
		ClientKey:  cliKeyPath,
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := noCA.GetOwnerKey(t.Context(), "u_mtls", PurposeEnc, 1); !errors.Is(err, ErrRemoteKey) {
		t.Fatalf("expected TLS verification failure without CA, got %v", err)
	}
	_ = noCA.Close()

	// Valid mTLS + concurrent race test.
	mtlsProvider, err := NewHTTPProvider(HTTPConfig{
		URL:             srv.URL,
		CA:              caPath,
		ClientCert:      cliCertPath,
		ClientKey:       cliKeyPath,
		MaxCacheEntries: 2,
		MaxRetries:      1,
		RetryBaseDelay:  5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewHTTPProvider mTLS: %v", err)
	}
	defer func() { _ = mtlsProvider.Close() }()

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			owner := fmt.Sprintf("u_%d", idx%4)
			dk, err := mtlsProvider.GetOwnerKey(t.Context(), owner, PurposeEnc, 1)
			if err != nil {
				t.Errorf("concurrent GetOwnerKey(%s): %v", owner, err)
				return
			}
			dk.Zeroize()
		}(i)
	}
	wg.Wait()

	// Redirect refusal test (must not follow redirects or leak bearer token).
	tokenFile := filepath.Join(dir, "tok")
	_ = os.WriteFile(tokenFile, []byte("secret-bearer"), 0o600)
	var targetHit atomic.Bool
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()

	rp, err := NewHTTPProvider(HTTPConfig{
		URL:                      redirSrv.URL,
		TokenFile:                tokenFile,
		AllowInsecureHTTPForTest: true,
		MaxRetries:               -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rp.Close() }()
	if _, err := rp.GetOwnerKey(t.Context(), "u_redir", PurposeEnc, 1); !errors.Is(err, ErrRemoteKey) {
		t.Fatalf("expected ErrRemoteKey on redirect, got %v", err)
	}
	if targetHit.Load() {
		t.Fatalf("HTTPProvider followed redirect!")
	}

	// Timeout test.
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()
	sp, err := NewHTTPProvider(HTTPConfig{
		URL:                      slowSrv.URL,
		TokenFile:                tokenFile,
		Timeout:                  30 * time.Millisecond,
		AllowInsecureHTTPForTest: true,
		MaxRetries:               -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sp.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
	defer cancel()
	if _, err := sp.GetOwnerKey(ctx, "u_slow", PurposeEnc, 1); err == nil {
		t.Fatalf("expected timeout error")
	}
}
