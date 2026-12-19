package cache

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/jklqw/strata/internal/blobstore"
)

type memStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemStore() *memStore { return &memStore{data: make(map[string][]byte)} }

func (m *memStore) k(owner, id string) string { return owner + ":" + id }

func (m *memStore) Check(_ context.Context, owner string, ids []string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var missing []string
	for _, id := range ids {
		if _, ok := m.data[m.k(owner, id)]; !ok {
			missing = append(missing, id)
		}
	}
	return missing, nil
}

func (m *memStore) Put(_ context.Context, owner, id string, r io.Reader, _ int64) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.data[m.k(owner, id)] = b
	m.mu.Unlock()
	return nil
}

func (m *memStore) Get(_ context.Context, owner, id string) (io.ReadCloser, error) {
	m.mu.Lock()
	b, ok := m.data[m.k(owner, id)]
	m.mu.Unlock()
	if !ok {
		return nil, blobstore.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memStore) Delete(_ context.Context, owner, id string) error {
	m.mu.Lock()
	delete(m.data, m.k(owner, id))
	m.mu.Unlock()
	return nil
}

func (m *memStore) List(_ context.Context, _, _, _ string) ([]string, string, error) {
	return nil, "", nil
}

func (m *memStore) Usage(_ context.Context, _ string) (int64, error) { return 0, nil }

func TestChunkCacheLRUIsolationAndCorruptFallback(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	up := newMemStore()

	// Cap at 10 bytes -> holds at most two 5-byte chunks.
	cc, err := NewChunkCache(dir, 10, up)
	if err != nil {
		t.Fatalf("NewChunkCache: %v", err)
	}

	if err := cc.Put(ctx, "owner-a", "c1", bytes.NewReader([]byte("11111")), 5); err != nil {
		t.Fatalf("Put c1: %v", err)
	}
	if err := cc.Put(ctx, "owner-a", "c2", bytes.NewReader([]byte("22222")), 5); err != nil {
		t.Fatalf("Put c2: %v", err)
	}
	// Hit c1 so c2 becomes LRU.
	rc, err := cc.Get(ctx, "owner-a", "c1")
	if err != nil {
		t.Fatalf("Get c1: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "11111" {
		t.Fatalf("unexpected c1: %q", string(got))
	}

	// Put c3 -> must evict c2 (LRU), keeping c1 & c3.
	if err := cc.Put(ctx, "owner-a", "c3", bytes.NewReader([]byte("33333")), 5); err != nil {
		t.Fatalf("Put c3: %v", err)
	}
	st := cc.Stats()
	if st.Hits != 1 || st.Evictions != 1 || st.Bytes != 10 {
		t.Fatalf("unexpected cache stats: %+v", st)
	}

	// Cross-owner isolation: owner-b must NOT hit owner-a's cached chunk.
	if _, err := cc.Get(ctx, "owner-b", "c1"); err == nil {
		t.Fatal("expected ErrNotFound for owner-b reading owner-a's chunk")
	}

	// Corrupt/deleted local file falls back cleanly to upstream.
	_, oh, rel := cc.keyAndRel("owner-a", "c1")
	_ = oh
	_ = os.Remove(filepath.Join(dir, rel))
	rc2, err := cc.Get(ctx, "owner-a", "c1")
	if err != nil {
		t.Fatalf("expected upstream fallback after missing cache file: %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != "11111" {
		t.Fatalf("unexpected fallback bytes: %q", string(got2))
	}
}
