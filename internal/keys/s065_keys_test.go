package keys

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
)

func TestS065KeyVersionRotationAndWrongVersion(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	raw := make([]byte, KeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	lp, err := NewLocalProvider(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lp.Close() }()

	dk1, err := lp.GetOwnerKey(t.Context(), "u_rot", PurposeEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dk1.KeyVersion != 1 || !strings.HasPrefix(dk1.KeyID, "loc-v1-") {
		t.Fatalf("expected v1 loc-v1-* key, got ver=%d id=%q", dk1.KeyVersion, dk1.KeyID)
	}

	// Rotate default active version to 2.
	if err := lp.SetActiveKeyVersion(2); err != nil {
		t.Fatal(err)
	}
	dk2, err := lp.GetOwnerKey(t.Context(), "u_rot", PurposeEnc, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dk2.KeyVersion != 2 || !strings.HasPrefix(dk2.KeyID, "loc-v2-") || dk2.Key.Equal(dk1.Key) {
		t.Fatalf("expected distinct v2 key, got ver=%d id=%q", dk2.KeyVersion, dk2.KeyID)
	}

	// Resolving v1 by historical key_id after rotation returns exact v1 material.
	resolvedV1, err := ResolveKeyByID(t.Context(), lp, "u_rot", PurposeEnc, dk1.KeyID)
	if err != nil {
		t.Fatalf("ResolveKeyByID(v1): %v", err)
	}
	defer resolvedV1.Zeroize()
	if resolvedV1.KeyVersion != 1 || !resolvedV1.Key.Equal(dk1.Key) {
		t.Fatalf("resolved v1 key mismatch: ver=%d equal=%v", resolvedV1.KeyVersion, resolvedV1.Key.Equal(dk1.Key))
	}

	// Wrong key_id or forged version is rejected cleanly.
	if _, err := ResolveKeyByID(t.Context(), lp, "u_rot", PurposeEnc, "loc-v1-deadbeefdeadbeefdeadbeef"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound for mismatched digest key_id, got %v", err)
	}
	if _, err := ResolveKeyByID(t.Context(), lp, "u_rot", PurposeEnc, "opaque-no-version"); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("expected ErrKeyNotFound for unparseable key_id, got %v", err)
	}

	// Verify HTTPProvider rotation + ResolveKeyByID across active v2 -> historical v1.
	var activeVer atomic.Uint32
	activeVer.Store(1)
	ownerRoot := bytes.Repeat([]byte{0x5a}, KeySize)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			OwnerID    string  `json:"owner_id"`
			KeyVersion *uint32 `json:"key_version"`
		}
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &req)
		ver := activeVer.Load()
		if req.KeyVersion != nil {
			ver = *req.KeyVersion
		}
		respKey := append([]byte(nil), ownerRoot...)
		respKey[0] = byte(ver)
		_ = json.NewEncoder(w).Encode(deriveResponse{
			Key:        respKey,
			KeyID:      fmt.Sprintf("hearth-k-v%d", ver),
			KeyVersion: ver,
		})
	}))
	defer srv.Close()

	tokFile := filepath.Join(dir, "hearth.token")
	if err := os.WriteFile(tokFile, []byte("test-bearer-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProvider(HTTPConfig{
		URL:          srv.URL,
		TokenFile:    tokFile,
		DisableCache: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	hp.client = srv.Client()
	defer func() { _ = hp.Close() }()

	hdk1, err := hp.GetOwnerKey(t.Context(), "u_rot", PurposeManifest, 0)
	if err != nil {
		t.Fatal(err)
	}
	if hdk1.KeyVersion != 1 || hdk1.KeyID != "hearth-k-v1" {
		t.Fatalf("unexpected HTTP v1 key: %v", hdk1)
	}
	activeVer.Store(2)
	// Bypass TTL cache for active lookup by closing/reopening HTTPProvider simulating restart after rotation.
	_ = hp.Close()
	hp2, err := NewHTTPProvider(HTTPConfig{URL: srv.URL, TokenFile: tokFile})
	if err != nil {
		t.Fatal(err)
	}
	hp2.client = srv.Client()
	defer func() { _ = hp2.Close() }()

	hdk2, err := hp2.GetOwnerKey(t.Context(), "u_rot", PurposeManifest, 0)
	if err != nil {
		t.Fatal(err)
	}
	if hdk2.KeyVersion != 2 || hdk2.KeyID != "hearth-k-v2" {
		t.Fatalf("expected active HTTP v2 after rotation, got %v", hdk2)
	}
	hResolved1, err := ResolveKeyByID(t.Context(), hp2, "u_rot", PurposeManifest, "hearth-k-v1")
	if err != nil {
		t.Fatalf("HTTP ResolveKeyByID(v1): %v", err)
	}
	defer hResolved1.Zeroize()
	if !hResolved1.Key.Equal(hdk1.Key) || hResolved1.KeyVersion != 1 {
		t.Fatalf("HTTP resolved v1 key mismatch")
	}
	dk1.Zeroize()
	dk2.Zeroize()
	hdk1.Zeroize()
	hdk2.Zeroize()
}

func TestS065ZeroKeyLeaksReflectionAndFormatting(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	masterBytes := []byte("0123456789ABCDEF0123456789abcdef")
	if err := os.WriteFile(keyPath, masterBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	lp, err := NewLocalProvider(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lp.Close() }()

	dk, err := lp.GetOwnerKey(t.Context(), "u_noleak", PurposeEnc, 1)
	if err != nil {
		t.Fatal(err)
	}
	dkBytes := dk.Key.CopyBytes()
	defer dk.Zeroize()

	secrets := [][]byte{masterBytes, dkBytes[:]}
	needles := make([]string, 0, len(secrets)*4)
	for _, s := range secrets {
		needles = append(needles,
			string(s),
			hex.EncodeToString(s),
			base64.StdEncoding.EncodeToString(s),
			base64.RawStdEncoding.EncodeToString(s),
		)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	logger.Info("inspect", slog.Any("sk", dk.Key), slog.Any("dk", dk), slog.Any("lp", lp))

	outputs := []string{
		logBuf.String(),
		fmt.Sprintf("%v|%s|%q|%+v|%#v|%x", dk.Key, dk.Key, dk.Key, dk.Key, dk.Key, dk.Key),
		fmt.Sprintf("%v|%s|%q|%+v|%#v|%x", dk, dk, dk, dk, dk, dk),
		fmt.Sprintf("%v|%+v|%#v", lp, lp, lp),
	}

	if _, mErr := json.Marshal(dk.Key); mErr != nil {
		outputs = append(outputs, mErr.Error())
	}
	if _, mErr := json.Marshal(dk); mErr == nil {
		outputs = append(outputs, string(mustMarshal(t, dk)))
	}

	// Reflection check: confirm json/fmt exported views never reveal raw bytes of SecretKey/DerivedKey/LocalProvider.
	for _, target := range []any{dk, &lp} {
		rv := reflect.ValueOf(target)
		if dumped := reflectDumpExported(rv); dumped != "" {
			outputs = append(outputs, dumped)
		}
	}

	// Simulated panic recovery holding DerivedKey.
	var panicOut string
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicOut = fmt.Sprintf("recovered=%v", r)
			}
		}()
		panic(dk)
	}()
	outputs = append(outputs, panicOut)

	combined := strings.Join(outputs, "\n")
	for _, needle := range needles {
		if needle != "" && strings.Contains(combined, needle) {
			t.Fatalf("SECRET KEY LEAK DETECTED in formatted/logged/reflected output (%d bytes matched)", len(needle))
		}
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func reflectDumpExported(v reflect.Value) string {
	var b strings.Builder
	var walk func(reflect.Value, int)
	walk = func(cur reflect.Value, depth int) {
		if depth > 4 || !cur.IsValid() {
			return
		}
		if cur.Kind() == reflect.Pointer {
			if cur.IsNil() {
				return
			}
			walk(cur.Elem(), depth+1)
			return
		}
		if cur.Kind() != reflect.Struct {
			return
		}
		t := cur.Type()
		for i := range cur.NumField() {
			sf := t.Field(i)
			if !sf.IsExported() {
				continue
			}
			fv := cur.Field(i)
			fmt.Fprintf(&b, "%s=%v;", sf.Name, fv.Interface())
			walk(fv, depth+1)
		}
	}
	walk(v, 0)
	return b.String()
}

func FuzzS065LocalKeyFile(f *testing.F) {
	f.Add(bytes.Repeat([]byte{0x11}, KeySize))
	f.Add(make([]byte, KeySize))
	f.Add([]byte("short"))
	f.Add(bytes.Repeat([]byte{0xff}, 128))

	tmpDir := f.TempDir()
	keyPath := filepath.Join(tmpDir, "fuzz-master.key")
	f.Fuzz(func(_ *testing.T, data []byte) {
		if len(data) > 4096 {
			return
		}
		_ = os.Remove(keyPath)
		if err := os.WriteFile(keyPath, data, 0o600); err != nil {
			return
		}
		_ = os.Chmod(keyPath, 0o600)
		lp, err := NewLocalProvider(keyPath)
		if err == nil && lp != nil {
			_ = lp.Close()
		}
	})
}

func FuzzS065HTTPKeyResponse(f *testing.F) {
	goodB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, KeySize))
	f.Add([]byte(fmt.Sprintf(`{"key":"%s","key_id":"hearth-k-v1","key_version":1}`, goodB64)))
	f.Add([]byte(`{"key":"","key_id":"bad","key_version":0}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(_ *testing.T, data []byte) {
		sk, _, _, err := parseHTTPDeriveResponse(data, 1)
		if err == nil {
			sk.Zeroize()
		}
		sk2, _, _, err2 := parseHTTPDeriveResponse(data, 0)
		if err2 == nil {
			sk2.Zeroize()
		}
	})
}
