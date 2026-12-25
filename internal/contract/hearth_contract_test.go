// Package contract verifies Strata's client-side integrations against an in-process
// fake Hearth server implementing AGENTS.md Appendix A.1-A.3 (docs/hearth-contract.md v1.0).
package contract

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/hooks"
	"github.com/jklqw/strata/internal/keys"
)

type fakeHearth struct {
	mu           sync.Mutex
	token        string
	blobs        map[string]map[string][]byte // owner -> id -> bytes
	quotaReject  bool
	derivedCount int
}

func newFakeHearth(token string) *fakeHearth {
	return &fakeHearth{
		token: token,
		blobs: make(map[string]map[string][]byte),
	}
}

func (f *fakeHearth) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.token != "" && r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/keys:derive":
		var req struct {
			OwnerID    string `json:"owner_id"`
			Purpose    string `json:"purpose"`
			KeyVersion *int   `json:"key_version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.OwnerID == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var key [32]byte
		_, _ = rand.Read(key[:])
		ver := 1
		if req.KeyVersion != nil {
			ver = *req.KeyVersion
		}
		f.mu.Lock()
		f.derivedCount++
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key_id":      "kid_hearth_v1",
			"key_version": ver,
			"key":         base64.StdEncoding.EncodeToString(key[:]),
		})

	case r.Method == http.MethodPost && r.URL.Path == "/v1/blobs:check":
		owner := r.Header.Get("X-Strata-Owner")
		var req struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		bucket := f.blobs[owner]
		var missing []string
		for _, id := range req.IDs {
			if _, ok := bucket[id]; !ok {
				missing = append(missing, id)
			}
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"missing": missing})

	case r.Method == http.MethodGet && r.URL.Path == "/v1/blobs:usage":
		owner := r.Header.Get("X-Strata-Owner")
		f.mu.Lock()
		var total int64
		var count int64
		for _, b := range f.blobs[owner] {
			total += int64(len(b))
			count++
		}
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"bytes": total, "count": count})

	case strings.HasPrefix(r.URL.Path, "/v1/blobs/"):
		owner := r.Header.Get("X-Strata-Owner")
		id := strings.TrimPrefix(r.URL.Path, "/v1/blobs/")
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.blobs[owner] == nil {
			f.blobs[owner] = make(map[string][]byte)
		}
		switch r.Method {
		case http.MethodHead:
			if _, ok := f.blobs[owner][id]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := f.blobs[owner][id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(data)
		case http.MethodPut:
			if f.quotaReject {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInsufficientStorage)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": "quota_exceeded", "message": "owner quota full"})
				return
			}
			data, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read failed", http.StatusBadRequest)
				return
			}
			if existing, ok := f.blobs[owner][id]; ok && len(existing) != len(data) {
				w.WriteHeader(http.StatusConflict)
				return
			}
			f.blobs[owner][id] = data
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			delete(f.blobs[owner], id)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestHearthContractEndToEnd(t *testing.T) {
	t.Parallel()
	const tok = "fake-hearth-test-token-0123456789"
	fh := newFakeHearth(tok)
	srv := httptest.NewTLSServer(fh)
	defer srv.Close()

	caPath := filepath.Join(t.TempDir(), "ca.pem")
	cert, err := x509.ParseCertificate(srv.TLS.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// A.1 BlobStore HTTP contract.
	bs, err := blobstore.NewHTTP(blobstore.HTTPConfig{
		URL:       srv.URL,
		TokenFile: tokFile,
		CA:        caPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = bs.Close() }()

	id1 := strings.Repeat("a", 64)
	payload := []byte("encrypted-opaque-chunk-data")

	// Missing check before PUT.
	missing, err := bs.Check(ctx, "owner_a", []string{id1})
	if err != nil || len(missing) != 1 || missing[0] != id1 {
		t.Fatalf("expected missing=[%s], got %v err=%v", id1, missing, err)
	}
	if err := bs.Put(ctx, "owner_a", id1, bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("Put owner_a failed: %v", err)
	}
	// Cross-owner isolation: owner_b must NOT see owner_a's blob.
	if exists, err := bs.Head(ctx, "owner_b", id1); err != nil || exists {
		t.Fatalf("cross-owner leak: owner_b saw owner_a blob (exists=%v err=%v)", exists, err)
	}
	// Conflict 409 on same ID with different size.
	other := []byte("different-size-bytes-here!!")
	other = append(other, '!')
	if err := bs.Put(ctx, "owner_a", id1, bytes.NewReader(other), int64(len(other))); !errors.Is(err, blobstore.ErrConflict) {
		t.Fatalf("expected ErrConflict on size mismatch, got %v", err)
	}
	// Usage check.
	used, err := bs.Usage(ctx, "owner_a")
	if err != nil || used != int64(len(payload)) {
		t.Fatalf("expected usage=%d, got %d err=%v", len(payload), used, err)
	}
	// Quota exceeded 507 classification.
	fh.mu.Lock()
	fh.quotaReject = true
	fh.mu.Unlock()
	id2 := strings.Repeat("b", 64)
	if err := bs.Put(ctx, "owner_a", id2, bytes.NewReader(payload), int64(len(payload))); !errors.Is(err, blobstore.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded on HTTP 507, got %v", err)
	}

	// A.2 KeyProvider HTTP contract.
	kp, err := keys.NewHTTPProvider(keys.HTTPConfig{
		URL:       srv.URL,
		TokenFile: tokFile,
		CA:        caPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = kp.Close() }()

	dk, err := kp.GetOwnerKey(ctx, "owner_a", keys.PurposeEnc, 1)
	if err != nil || dk.KeyID == "" {
		t.Fatalf("GetOwnerKey failed: %+v err=%v", dk, err)
	}
	dk.Zeroize()

	// A.3 Signed webhook HMAC + 5-minute replay window contract.
	secret := []byte("hook-secret-at-least-16-bytes")
	body := []byte(`{"event":"post_stop","sandbox_id":"sbx_1","owner_id":"owner_a","ts":1735118400}`)
	now := time.Unix(1735118400, 0)
	tsHdr, sigHdr := hooks.SignPayload(secret, now.Unix(), body)
	if err := hooks.VerifySignature(secret, tsHdr, sigHdr, body, now, 5*time.Minute); err != nil {
		t.Fatalf("valid hook signature rejected: %v", err)
	}
	if err := hooks.VerifySignature(secret, tsHdr, sigHdr, append(body, ' '), now, 5*time.Minute); err == nil {
		t.Fatal("tampered hook body must be rejected")
	}
	if err := hooks.VerifySignature(secret, tsHdr, sigHdr, body, now.Add(6*time.Minute), 5*time.Minute); err == nil {
		t.Fatal("stale hook timestamp (>5m) must be rejected")
	}
}
