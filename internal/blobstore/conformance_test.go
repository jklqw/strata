package blobstore_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/jklqw/strata/internal/blobstore"
)

func testBlobID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

type fakeHearthServer struct {
	mu      sync.RWMutex
	token   string
	owners  map[string]map[string][]byte
	listCap int
}

func newFakeHearthServer(token string, listCap int) *fakeHearthServer {
	return &fakeHearthServer{
		token:   token,
		owners:  make(map[string]map[string][]byte),
		listCap: listCap,
	}
}

func (f *fakeHearthServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	owner := r.Header.Get("X-Strata-Owner")
	if err := blobstore.ValidateOwner(owner); err != nil {
		http.Error(w, "bad owner", http.StatusBadRequest)
		return
	}

	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/blobs:check":
		var req struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if len(req.IDs) > blobstore.MaxCheckBatch {
			http.Error(w, "batch too large", http.StatusBadRequest)
			return
		}
		f.mu.RLock()
		blobs := f.owners[owner]
		missing := make([]string, 0)
		for _, id := range req.IDs {
			if _, ok := blobs[id]; !ok {
				missing = append(missing, id)
			}
		}
		f.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"missing": missing})

	case r.Method == http.MethodGet && r.URL.Path == "/v1/blobs:usage":
		f.mu.RLock()
		blobs := f.owners[owner]
		var totalBytes int64
		var count int64
		for _, b := range blobs {
			totalBytes += int64(len(b))
			count++
		}
		f.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"bytes": totalBytes, "count": count})

	case r.Method == http.MethodGet && r.URL.Path == "/v1/blobs":
		prefix := r.URL.Query().Get("prefix")
		cursor := r.URL.Query().Get("cursor")
		limit := f.listCap
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed < limit {
				limit = parsed
			}
		}
		f.mu.RLock()
		blobs := f.owners[owner]
		all := make([]string, 0, len(blobs))
		for id := range blobs {
			if strings.HasPrefix(id, prefix) && (cursor == "" || id > cursor) {
				all = append(all, id)
			}
		}
		f.mu.RUnlock()
		sort.Strings(all)
		next := ""
		if len(all) > limit {
			all = all[:limit]
			next = all[len(all)-1]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ids": all, "next": next})

	case strings.HasPrefix(r.URL.Path, "/v1/blobs/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/blobs/")
		if err := blobstore.ValidateBlobID(id); err != nil {
			http.Error(w, "bad id", http.StatusBadRequest)
			return
		}
		switch r.Method {
		case http.MethodHead:
			f.mu.RLock()
			_, ok := f.owners[owner][id]
			f.mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)

		case http.MethodGet:
			f.mu.RLock()
			data, ok := f.owners[owner][id]
			f.mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			_, _ = w.Write(data)

		case http.MethodPut:
			body, err := io.ReadAll(io.LimitReader(r.Body, blobstore.MaxBlobSizeBytes+1))
			if err != nil {
				http.Error(w, "read err", http.StatusBadRequest)
				return
			}
			if int64(len(body)) > blobstore.MaxBlobSizeBytes {
				http.Error(w, "too large", http.StatusRequestEntityTooLarge)
				return
			}
			f.mu.Lock()
			blobs, ok := f.owners[owner]
			if !ok {
				blobs = make(map[string][]byte)
				f.owners[owner] = blobs
			}
			existing, exists := blobs[id]
			if exists {
				if bytes.Equal(existing, body) {
					f.mu.Unlock()
					w.WriteHeader(http.StatusOK)
					return
				}
				f.mu.Unlock()
				http.Error(w, "conflict", http.StatusConflict)
				return
			}
			blobs[id] = body
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)

		case http.MethodDelete:
			f.mu.Lock()
			if blobs, ok := f.owners[owner]; ok {
				delete(blobs, id)
			}
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func TestBlobStoreConformance(t *testing.T) {
	t.Parallel()

	t.Run("localfs", func(t *testing.T) {
		t.Parallel()
		runBlobStoreConformance(t, func(t *testing.T, pageSize int) blobstore.BlobStore {
			t.Helper()
			s, err := blobstore.NewLocalFS(t.TempDir(), blobstore.WithListPageSize(pageSize))
			if err != nil {
				t.Fatalf("NewLocalFS: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return s
		})
	})

	t.Run("http", func(t *testing.T) {
		t.Parallel()
		runBlobStoreConformance(t, func(t *testing.T, pageSize int) blobstore.BlobStore {
			t.Helper()
			const tok = "conformance-token-abc"
			srv := httptest.NewTLSServer(newFakeHearthServer(tok, pageSize))
			t.Cleanup(srv.Close)

			tokPath := filepath.Join(t.TempDir(), "token")
			if err := os.WriteFile(tokPath, []byte(tok), 0o600); err != nil {
				t.Fatal(err)
			}
			caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
			c, err := blobstore.NewHTTP(blobstore.HTTPConfig{
				URL:       srv.URL,
				TokenFile: tokPath,
				CAPEM:     caPEM,
				ListLimit: pageSize,
			})
			if err != nil {
				t.Fatalf("NewHTTP: %v", err)
			}
			t.Cleanup(func() { _ = c.Close() })
			return c
		})
	})
}

func runBlobStoreConformance(t *testing.T, newStore func(t *testing.T, pageSize int) blobstore.BlobStore) {
	t.Helper()

	t.Run("put_get_check_delete_idempotency_conflict", func(t *testing.T) {
		t.Parallel()
		s := newStore(t, 10)
		ctx := t.Context()

		id1 := testBlobID("blob-1")
		id2 := testBlobID("blob-2")
		idEmpty := testBlobID("blob-empty")
		payload1 := []byte("hello encrypted chunk payload")

		// Initially missing.
		missing, err := s.Check(ctx, "u_alice", []string{id1, id2})
		if err != nil || len(missing) != 2 {
			t.Fatalf("Check initial: missing=%v err=%v", missing, err)
		}
		if _, err := s.Get(ctx, "u_alice", id1); !blobstore.IsNotFound(err) {
			t.Fatalf("Get missing: got %v, want ErrNotFound", err)
		}

		// Put and idempotent re-Put.
		if err := s.Put(ctx, "u_alice", id1, bytes.NewReader(payload1), int64(len(payload1))); err != nil {
			t.Fatalf("Put id1: %v", err)
		}
		if err := s.Put(ctx, "u_alice", id1, bytes.NewReader(payload1), int64(len(payload1))); err != nil {
			t.Fatalf("idempotent Put id1: %v", err)
		}
		// Empty 0-byte blob.
		if err := s.Put(ctx, "u_alice", idEmpty, bytes.NewReader(nil), 0); err != nil {
			t.Fatalf("Put empty: %v", err)
		}

		// Conflict Put (same size different bytes, and different size).
		diffSameLen := append([]byte(nil), payload1...)
		diffSameLen[0] ^= 0xff
		if err := s.Put(ctx, "u_alice", id1, bytes.NewReader(diffSameLen), int64(len(diffSameLen))); !blobstore.IsConflict(err) {
			t.Fatalf("conflict Put (same len): got %v, want ErrConflict", err)
		}
		if err := s.Put(ctx, "u_alice", id1, bytes.NewReader([]byte("other")), 5); !blobstore.IsConflict(err) {
			t.Fatalf("conflict Put (diff len): got %v, want ErrConflict", err)
		}

		// Original content untouched.
		rc, err := s.Get(ctx, "u_alice", id1)
		if err != nil {
			t.Fatalf("Get id1: %v", err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !bytes.Equal(got, payload1) {
			t.Fatalf("Get content mismatch: err=%v got=%q", err, got)
		}

		rcEmpty, err := s.Get(ctx, "u_alice", idEmpty)
		if err != nil {
			t.Fatalf("Get empty: %v", err)
		}
		gotEmpty, err := io.ReadAll(rcEmpty)
		_ = rcEmpty.Close()
		if err != nil || len(gotEmpty) != 0 {
			t.Fatalf("Get empty mismatch: err=%v len=%d", err, len(gotEmpty))
		}

		// Check & Usage.
		missing, err = s.Check(ctx, "u_alice", []string{id1, id2, idEmpty})
		if err != nil || len(missing) != 1 || missing[0] != id2 {
			t.Fatalf("Check after Put: missing=%v err=%v", missing, err)
		}
		usage, err := s.Usage(ctx, "u_alice")
		if err != nil || usage != int64(len(payload1)) {
			t.Fatalf("Usage: got %d, want %d (err=%v)", usage, len(payload1), err)
		}

		// Delete + idempotent Delete.
		if err := s.Delete(ctx, "u_alice", id1); err != nil {
			t.Fatalf("Delete id1: %v", err)
		}
		if err := s.Delete(ctx, "u_alice", id1); err != nil {
			t.Fatalf("idempotent Delete id1: %v", err)
		}
		if _, err := s.Get(ctx, "u_alice", id1); !blobstore.IsNotFound(err) {
			t.Fatalf("Get after Delete: got %v, want ErrNotFound", err)
		}
	})

	t.Run("owner_isolation", func(t *testing.T) {
		t.Parallel()
		s := newStore(t, 10)
		ctx := t.Context()

		sharedID := testBlobID("same-id-different-owners")
		dataA := []byte("owner A secret data")
		dataB := []byte("owner B completely different payload")

		if err := s.Put(ctx, "u_alice", sharedID, bytes.NewReader(dataA), int64(len(dataA))); err != nil {
			t.Fatal(err)
		}
		// Owner B cannot read, list, check, or delete Owner A's blob.
		if _, err := s.Get(ctx, "u_bob", sharedID); !blobstore.IsNotFound(err) {
			t.Fatalf("owner B Get owner A blob: got %v, want ErrNotFound", err)
		}
		if missing, err := s.Check(ctx, "u_bob", []string{sharedID}); err != nil || len(missing) != 1 || missing[0] != sharedID {
			t.Fatalf("owner B Check leaked owner A existence: missing=%v err=%v", missing, err)
		}
		if ids, _, err := s.List(ctx, "u_bob", "", ""); err != nil || len(ids) != 0 {
			t.Fatalf("owner B List leaked owner A blobs: ids=%v err=%v", ids, err)
		}
		if usageB, err := s.Usage(ctx, "u_bob"); err != nil || usageB != 0 {
			t.Fatalf("owner B Usage leaked owner A bytes: usage=%d err=%v", usageB, err)
		}
		if err := s.Delete(ctx, "u_bob", sharedID); err != nil {
			t.Fatal(err)
		}

		// Owner B storing same blob ID with different content succeeds in its own namespace!
		if err := s.Put(ctx, "u_bob", sharedID, bytes.NewReader(dataB), int64(len(dataB))); err != nil {
			t.Fatalf("owner B Put same ID: %v", err)
		}
		rcA, err := s.Get(ctx, "u_alice", sharedID)
		if err != nil {
			t.Fatal(err)
		}
		gotA, _ := io.ReadAll(rcA)
		_ = rcA.Close()
		if !bytes.Equal(gotA, dataA) {
			t.Fatalf("owner A data corrupted by owner B")
		}
	})

	t.Run("pagination_prefix_and_check_batching", func(t *testing.T) {
		t.Parallel()
		s := newStore(t, 3)
		ctx := t.Context()

		var allIDs []string
		for i := range 7 {
			id := fmt.Sprintf("aa%02x%060x", i, i)
			allIDs = append(allIDs, id)
			if err := s.Put(ctx, "u_page", id, bytes.NewReader([]byte{byte(i)}), 1); err != nil {
				t.Fatal(err)
			}
		}
		otherID := fmt.Sprintf("bb%062x", 1)
		if err := s.Put(ctx, "u_page", otherID, bytes.NewReader([]byte{99}), 1); err != nil {
			t.Fatal(err)
		}

		var collected []string
		cursor := ""
		pages := 0
		for {
			ids, next, err := s.List(ctx, "u_page", "aa", cursor)
			if err != nil {
				t.Fatalf("List page %d: %v", pages, err)
			}
			collected = append(collected, ids...)
			pages++
			if next == "" {
				break
			}
			// Simulate mid-pagination deletion of cursor item; cursor must remain stable.
			if pages == 1 {
				_ = s.Delete(ctx, "u_page", next)
			}
			cursor = next
		}
		if pages != 3 {
			t.Fatalf("expected 3 pages for 7 items @ pageSize=3, got %d", pages)
		}
		if len(collected) != 7 || !sort.StringsAreSorted(collected) {
			t.Fatalf("unexpected paginated results: %v", collected)
		}
		for i := range allIDs {
			if collected[i] != allIDs[i] {
				t.Fatalf("page mismatch at %d: got %s want %s", i, collected[i], allIDs[i])
			}
		}

		// Batch check > 1000 IDs (2500 IDs).
		batch := make([]string, 2500)
		for i := range batch {
			batch[i] = testBlobID(fmt.Sprintf("batch-%d", i))
		}
		missing, err := s.Check(ctx, "u_page", batch)
		if err != nil || len(missing) != 2500 {
			t.Fatalf("Check 2500 IDs: len=%d err=%v", len(missing), err)
		}
	})

	t.Run("large_blob_and_cancellation", func(t *testing.T) {
		t.Parallel()
		s := newStore(t, 10)
		ctx := t.Context()

		const largeSize = 5 * 1024 * 1024
		largeData := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, largeSize/4)
		largeID := testBlobID("large-5mib")
		if err := s.Put(ctx, "u_large", largeID, bytes.NewReader(largeData), int64(len(largeData))); err != nil {
			t.Fatalf("Put 5 MiB: %v", err)
		}
		rc, err := s.Get(ctx, "u_large", largeID)
		if err != nil {
			t.Fatalf("Get 5 MiB: %v", err)
		}
		got, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil || !bytes.Equal(got, largeData) {
			t.Fatalf("5 MiB round-trip mismatch: err=%v len=%d", err, len(got))
		}

		// Oversize > 16 MiB rejected.
		overID := testBlobID("over-16mib")
		if err := s.Put(ctx, "u_large", overID, bytes.NewReader(nil), blobstore.MaxBlobSizeBytes+1); !blobstore.IsTooLarge(err) {
			t.Fatalf("expected ErrTooLarge for >16 MiB, got %v", err)
		}

		// Pre-canceled context rejected cleanly.
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if err := s.Put(cctx, "u_large", testBlobID("canceled"), bytes.NewReader([]byte("abc")), 3); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("concurrency_race", func(t *testing.T) {
		t.Parallel()
		s := newStore(t, 50)
		ctx := t.Context()

		var wg sync.WaitGroup
		for w := range 12 {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				owner := fmt.Sprintf("u_race_%d", worker%3)
				shared := testBlobID("race-shared")
				sharedData := []byte("shared-idempotent-payload")
				if err := s.Put(ctx, owner, shared, bytes.NewReader(sharedData), int64(len(sharedData))); err != nil {
					t.Errorf("concurrent idempotent Put: %v", err)
				}
				for i := range 5 {
					id := testBlobID(fmt.Sprintf("w-%d-%d", worker, i))
					payload := []byte(fmt.Sprintf("payload-%d-%d", worker, i))
					if err := s.Put(ctx, owner, id, bytes.NewReader(payload), int64(len(payload))); err != nil {
						t.Errorf("Put: %v", err)
						return
					}
					rc, err := s.Get(ctx, owner, id)
					if err != nil {
						t.Errorf("Get: %v", err)
						return
					}
					got, err := io.ReadAll(rc)
					_ = rc.Close()
					if err != nil || !bytes.Equal(got, payload) {
						t.Errorf("Get mismatch: %v", err)
					}
					if _, _, err := s.List(ctx, owner, "", ""); err != nil {
						t.Errorf("List: %v", err)
					}
					if _, err := s.Usage(ctx, owner); err != nil {
						t.Errorf("Usage: %v", err)
					}
				}
			}(w)
		}
		wg.Wait()
	})
}
