package blobstore_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
)

func TestLocalFSHostileInputsPermissionsShardsAndCrashSafety(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	s, err := blobstore.NewLocalFS(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	validID := testBlobID("valid-blob")
	ctx := t.Context()

	// Hostile owner IDs rejected.
	hostileOwners := []string{
		"",
		".",
		"..",
		"../escape",
		"a..b",
		"a/b",
		`a\b`,
		"a\x00b",
		"café",
		strings.Repeat("a", 129),
		"-leading",
		".leading",
	}
	for _, badOwner := range hostileOwners {
		if err := s.Put(ctx, badOwner, validID, bytes.NewReader([]byte("x")), 1); !errors.Is(err, blobstore.ErrInvalidInput) {
			t.Errorf("Put hostile owner %q: got %v, want ErrInvalidInput", badOwner, err)
		}
		if _, err := s.Get(ctx, badOwner, validID); !errors.Is(err, blobstore.ErrInvalidInput) {
			t.Errorf("Get hostile owner %q: got %v, want ErrInvalidInput", badOwner, err)
		}
	}

	// Hostile blob IDs (including uppercase case tricks, traversal, NUL, Unicode, short/long).
	hostileIDs := []string{
		"",
		"..",
		"../" + validID[:61],
		validID[:32] + "/" + validID[33:],
		validID[:32] + `\` + validID[33:],
		validID[:63] + "\x00",
		strings.ToUpper(validID), // case trick
		validID[:63],
		validID + "0",
		"é" + validID[2:],
	}
	for _, badID := range hostileIDs {
		if err := s.Put(ctx, "u_alice", badID, bytes.NewReader([]byte("x")), 1); !errors.Is(err, blobstore.ErrInvalidInput) {
			t.Errorf("Put hostile id %q: got %v, want ErrInvalidInput", badID, err)
		}
		if _, err := s.Get(ctx, "u_alice", badID); !errors.Is(err, blobstore.ErrInvalidInput) {
			t.Errorf("Get hostile id %q: got %v, want ErrInvalidInput", badID, err)
		}
	}

	// Case distinctness on owners: "Alice" and "alice" must stay isolated.
	if err := s.Put(ctx, "Alice", validID, bytes.NewReader([]byte("UPPER")), 5); err != nil {
		t.Fatal(err)
	}
	if err := s.Put(ctx, "alice", validID, bytes.NewReader([]byte("lower")), 5); err != nil {
		t.Fatal(err)
	}
	rcUpper, err := s.Get(ctx, "Alice", validID)
	if err != nil {
		t.Fatal(err)
	}
	bUpper, _ := io.ReadAll(rcUpper)
	_ = rcUpper.Close()
	if string(bUpper) != "UPPER" {
		t.Fatalf("case trick collided owner namespaces: got %q", bUpper)
	}

	// Verify sharded path ab/cd/<id> and strict 0700/0600 modes.
	ns, err := blobstore.OwnerNamespace("alice")
	if err != nil {
		t.Fatal(err)
	}
	shardDir := filepath.Join(dir, "owners", ns, "blobs", validID[0:2], validID[2:4])
	blobFile := filepath.Join(shardDir, validID)
	dinfo, err := os.Stat(shardDir)
	if err != nil || dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("shard dir mode mismatch: err=%v mode=%v", err, dinfo)
	}
	finfo, err := os.Stat(blobFile)
	if err != nil || finfo.Mode().Perm() != 0o600 {
		t.Fatalf("blob file mode mismatch: err=%v mode=%v", err, finfo)
	}

	// Planted symlink inside blobs/ is refused.
	symID := testBlobID("symlink-trap")
	symShard := filepath.Join(dir, "owners", ns, "blobs", symID[0:2], symID[2:4])
	if err := os.MkdirAll(symShard, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(symShard, symID)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "alice", symID); !errors.Is(err, blobstore.ErrFatal) {
		t.Fatalf("expected symlink in blob dir to fail with ErrFatal, got %v", err)
	}

	// Simulated crash mid-Put (failing reader / canceled ctx) leaves zero visible partial blobs.
	crashID := testBlobID("crash-mid-put")
	failReader := io.MultiReader(bytes.NewReader([]byte("partial")), errReader{err: errors.New("simulated disk/net crash")})
	if err := s.Put(ctx, "alice", crashID, failReader, 1024); err == nil {
		t.Fatal("expected Put with failing reader to fail")
	}
	if _, err := s.Get(ctx, "alice", crashID); !blobstore.IsNotFound(err) {
		t.Fatalf("crashed Put left visible blob: %v", err)
	}
	if missing, err := s.Check(ctx, "alice", []string{crashID}); err != nil || len(missing) != 1 {
		t.Fatalf("crashed Put visible in Check: missing=%v err=%v", missing, err)
	}
}

func TestHTTPErrorClassificationRetryStreamingAndSecurity(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "token")
	if err := os.WriteFile(tokPath, []byte("http-test-token"), 0o600); err != nil {
		t.Fatal(err)
	}

	var statusOverride atomic.Int32
	var hits atomic.Int32
	var failFirst atomic.Int32
	var stored syncByteMap

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if st := statusOverride.Load(); st != 0 {
			w.WriteHeader(int(st))
			return
		}
		if failFirst.Load() > 0 {
			failFirst.Add(-1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/blobs/") {
			id := strings.TrimPrefix(r.URL.Path, "/v1/blobs/")
			switch r.Method {
			case http.MethodHead:
				if stored.has(id) {
					w.WriteHeader(http.StatusOK)
				} else {
					w.WriteHeader(http.StatusNotFound)
				}
			case http.MethodPut:
				b, _ := io.ReadAll(r.Body)
				stored.set(id, b)
				w.WriteHeader(http.StatusCreated)
			case http.MethodGet:
				b, ok := stored.get(id)
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_, _ = w.Write(b)
			}
		}
	}))
	defer srv.Close()

	// TLS required by default.
	if _, err := blobstore.NewHTTP(blobstore.HTTPConfig{URL: srv.URL, TokenFile: tokPath}); err == nil {
		t.Fatalf("expected http:// to be rejected by default")
	}

	c, err := blobstore.NewHTTP(blobstore.HTTPConfig{
		URL:                      srv.URL,
		TokenFile:                tokPath,
		AllowInsecureHTTPForTest: true,
		MaxRetries:               2,
		RetryBaseDelay:           5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	id := testBlobID("classify-1")
	payload := []byte("seekable payload")

	// Error classifications without retries for fatal statuses.
	for _, tc := range []struct {
		status int
		check  func(error) bool
	}{
		{http.StatusPaymentRequired, blobstore.IsQuotaExceeded},
		{http.StatusInsufficientStorage, blobstore.IsQuotaExceeded},
		{http.StatusConflict, blobstore.IsConflict},
		{http.StatusRequestEntityTooLarge, blobstore.IsTooLarge},
		{http.StatusForbidden, func(e error) bool { return errors.Is(e, blobstore.ErrFatal) }},
	} {
		before := hits.Load()
		statusOverride.Store(int32(tc.status))
		err := c.Put(t.Context(), "u_alice", id, bytes.NewReader(payload), int64(len(payload)))
		if !tc.check(err) {
			t.Fatalf("status %d: unexpected error %v", tc.status, err)
		}
		if hits.Load()-before != 1 {
			t.Fatalf("status %d must not retry (got %d calls)", tc.status, hits.Load()-before)
		}
	}
	statusOverride.Store(0)

	// Seekable Put retries on 503 and succeeds.
	failFirst.Store(2)
	if err := c.Put(t.Context(), "u_alice", id, bytes.NewReader(payload), int64(len(payload))); err != nil {
		t.Fatalf("seekable retry failed: %v", err)
	}
	if ok, err := c.Head(t.Context(), "u_alice", id); err != nil || !ok {
		t.Fatalf("Head after Put: ok=%v err=%v", ok, err)
	}

	// Non-seekable io.Pipe Put MUST NOT retry on 503.
	beforeNonSeek := hits.Load()
	failFirst.Store(1)
	pr, pw := io.Pipe()
	t.Cleanup(func() {
		_ = pr.Close()
		_ = pw.Close()
	})
	go func() {
		_, _ = pw.Write(payload)
		_ = pw.Close()
	}()
	if err := c.Put(t.Context(), "u_alice", testBlobID("pipe-no-retry"), pr, int64(len(payload))); !errors.Is(err, blobstore.ErrFatal) {
		t.Fatalf("expected non-seekable failed Put to not retry, got %v", err)
	}
	if hits.Load()-beforeNonSeek != 1 {
		t.Fatalf("non-seekable Put retried %d times!", hits.Load()-beforeNonSeek)
	}

	// Streaming 16 MiB via io.Pipe without buffering whole blob on client.
	failFirst.Store(0)
	pipeID := testBlobID("stream-16mib")
	pr16, pw16 := io.Pipe()
	go func() {
		chunk := bytes.Repeat([]byte("A"), 64*1024)
		for range int(blobstore.MaxBlobSizeBytes) / len(chunk) {
			if _, werr := pw16.Write(chunk); werr != nil {
				_ = pw16.CloseWithError(werr)
				return
			}
		}
		_ = pw16.Close()
	}()
	if err := c.Put(t.Context(), "u_alice", pipeID, pr16, blobstore.MaxBlobSizeBytes); err != nil {
		t.Fatalf("streaming 16 MiB Put: %v", err)
	}
	rc, err := c.Get(t.Context(), "u_alice", pipeID)
	if err != nil {
		t.Fatalf("streaming 16 MiB Get: %v", err)
	}
	h := sha256.New()
	n, err := io.Copy(h, rc)
	_ = rc.Close()
	if err != nil || n != blobstore.MaxBlobSizeBytes {
		t.Fatalf("streaming 16 MiB Get read: n=%d err=%v", n, err)
	}
	wantSum := sha256.Sum256(bytes.Repeat([]byte("A"), int(blobstore.MaxBlobSizeBytes)))
	if hex.EncodeToString(h.Sum(nil)) != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("16 MiB streaming checksum mismatch")
	}

	// Redirect refusal test.
	targetHit := false
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, targetSrv.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	rcClient, err := blobstore.NewHTTP(blobstore.HTTPConfig{
		URL:                      redirSrv.URL,
		TokenFile:                tokPath,
		AllowInsecureHTTPForTest: true,
		MaxRetries:               -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rcClient.Close() }()
	if _, err := rcClient.Usage(context.Background(), "u_alice"); !errors.Is(err, blobstore.ErrFatal) {
		t.Fatalf("expected ErrFatal on redirect, got %v", err)
	}
	if targetHit {
		t.Fatalf("HTTPClient followed redirect!")
	}
}

type errReader struct{ err error }

func (e errReader) Read(_ []byte) (int, error) { return 0, e.err }

type syncByteMap struct {
	mu atomic.Bool
	m  map[string][]byte
}

func (s *syncByteMap) lock() {
	for !s.mu.CompareAndSwap(false, true) {
	}
}

func (s *syncByteMap) unlock() { s.mu.Store(false) }

func (s *syncByteMap) set(k string, v []byte) {
	s.lock()
	defer s.unlock()
	if s.m == nil {
		s.m = make(map[string][]byte)
	}
	s.m[k] = v
}

func (s *syncByteMap) get(k string) ([]byte, bool) {
	s.lock()
	defer s.unlock()
	v, ok := s.m[k]
	return v, ok
}

func (s *syncByteMap) has(k string) bool {
	s.lock()
	defer s.unlock()
	_, ok := s.m[k]
	return ok
}
