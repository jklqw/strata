package cache

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/jklqw/strata/internal/blobstore"
)

// Stats reports current cache counters and footprint.
type Stats struct {
	Hits      int64 `json:"hits"`
	Misses    int64 `json:"misses"`
	Evictions int64 `json:"evictions"`
	Bytes     int64 `json:"bytes"`
	Entries   int   `json:"entries"`
}

type cacheEntry struct {
	key     string
	relPath string
	size    int64
	inUse   int
	elem    *list.Element
}

// ChunkCache wraps a BlobStore with an owner-isolated, bounded LRU disk cache
// for already-encrypted opaque chunks (ADR-0007).
type ChunkCache struct {
	upstream blobstore.BlobStore
	dir      string
	maxBytes int64

	mu        sync.Mutex
	lru       *list.List // front = most recently used, back = least recently used
	entries   map[string]*cacheEntry
	curBytes  int64
	hits      int64
	misses    int64
	evictions int64
}

// NewChunkCache initializes a ChunkCache rooted at dir with a hard maxBytes ceiling,
// reconciling any existing files and cleaning orphaned .tmp files.
func NewChunkCache(dir string, maxBytes int64, upstream blobstore.BlobStore) (*ChunkCache, error) {
	if upstream == nil {
		return nil, errors.New("cache: upstream blobstore is required")
	}
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("cache: directory is required")
	}
	clean := filepath.Clean(dir)
	if err := os.MkdirAll(filepath.Join(clean, ".tmp"), 0o700); err != nil {
		return nil, fmt.Errorf("cache: mkdir %s: %w", clean, err)
	}
	c := &ChunkCache{
		upstream: upstream,
		dir:      clean,
		maxBytes: maxBytes,
		lru:      list.New(),
		entries:  make(map[string]*cacheEntry),
	}
	if err := c.reconcileStartup(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *ChunkCache) reconcileStartup() error {
	// Clean orphaned .tmp files from prior crash.
	tmpDir := filepath.Join(c.dir, ".tmp")
	if entries, err := os.ReadDir(tmpDir); err == nil {
		for _, e := range entries {
			_ = os.Remove(filepath.Join(tmpDir, e.Name()))
		}
	}
	// Index existing owner-sharded cache files.
	ownerDirs, err := os.ReadDir(c.dir)
	if err != nil {
		return fmt.Errorf("cache: scan dir: %w", err)
	}
	for _, od := range ownerDirs {
		if !od.IsDir() || od.Name() == ".tmp" {
			continue
		}
		files, fErr := os.ReadDir(filepath.Join(c.dir, od.Name()))
		if fErr != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			info, iErr := f.Info()
			if iErr != nil {
				continue
			}
			rel := filepath.Join(od.Name(), f.Name())
			key := od.Name() + "/" + f.Name()
			ent := &cacheEntry{key: key, relPath: rel, size: info.Size()}
			ent.elem = c.lru.PushBack(ent)
			c.entries[key] = ent
			c.curBytes += info.Size()
		}
	}
	c.evictLocked()
	return nil
}

func ownerHash(owner string) string {
	sum := sha256.Sum256([]byte(owner))
	return hex.EncodeToString(sum[:])
}

func validateCacheKey(id string) error {
	if id == "" || len(id) > 128 || strings.ContainsAny(id, "/\\\x00") || id == "." || id == ".." {
		return blobstore.ErrInvalidInput
	}
	return nil
}

func (c *ChunkCache) keyAndRel(owner, id string) (string, string, string) {
	oh := ownerHash(owner)
	return oh + "/" + id, oh, filepath.Join(oh, id)
}

// Stats returns a snapshot of cache hits, misses, evictions, bytes, and entry count.
func (c *ChunkCache) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stats{
		Hits:      c.hits,
		Misses:    c.misses,
		Evictions: c.evictions,
		Bytes:     c.curBytes,
		Entries:   len(c.entries),
	}
}

// Check delegates directly to upstream BlobStore.
func (c *ChunkCache) Check(ctx context.Context, owner string, ids []string) ([]string, error) {
	return c.upstream.Check(ctx, owner, ids)
}

// List delegates directly to upstream BlobStore.
func (c *ChunkCache) List(ctx context.Context, owner, prefix, cursor string) ([]string, string, error) {
	return c.upstream.List(ctx, owner, prefix, cursor)
}

// Usage delegates directly to upstream BlobStore.
func (c *ChunkCache) Usage(ctx context.Context, owner string) (int64, error) {
	return c.upstream.Usage(ctx, owner)
}

// Delete removes (owner, id) from upstream and from local cache.
func (c *ChunkCache) Delete(ctx context.Context, owner, id string) error {
	err := c.upstream.Delete(ctx, owner, id)
	c.Invalidate(owner, id)
	return err
}

// Invalidate drops (owner, id) from local cache (e.g. on corrupt/truncated read fallback).
func (c *ChunkCache) Invalidate(owner, id string) {
	if validateCacheKey(id) != nil {
		return
	}
	key, _, rel := c.keyAndRel(owner, id)
	c.mu.Lock()
	if ent, ok := c.entries[key]; ok {
		c.lru.Remove(ent.elem)
		delete(c.entries, key)
		c.curBytes -= ent.size
	}
	c.mu.Unlock()
	_ = os.Remove(filepath.Join(c.dir, rel))
}

// Put writes through to upstream first and populates the local cache if size <= maxBytes.
func (c *ChunkCache) Put(ctx context.Context, owner, id string, r io.Reader, size int64) error {
	if err := validateCacheKey(id); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(r, blobstore.MaxBlobSizeBytes+1))
	if err != nil {
		return err
	}
	if int64(len(data)) > blobstore.MaxBlobSizeBytes {
		return blobstore.ErrTooLarge
	}
	if err := c.upstream.Put(ctx, owner, id, bytes.NewReader(data), size); err != nil {
		return err
	}
	_ = c.storeLocal(owner, id, data)
	return nil
}

// Get serves (owner, id) from the local LRU cache on hit, or fetches from upstream and caches on miss.
func (c *ChunkCache) Get(ctx context.Context, owner, id string) (io.ReadCloser, error) {
	if err := validateCacheKey(id); err != nil {
		return nil, err
	}
	key, _, rel := c.keyAndRel(owner, id)

	c.mu.Lock()
	ent, ok := c.entries[key]
	if ok {
		c.lru.MoveToFront(ent.elem)
		ent.inUse++
		c.hits++
	} else {
		c.misses++
	}
	c.mu.Unlock()

	if ok {
		f, err := os.Open(filepath.Join(c.dir, rel)) // #nosec G304 -- rel uses sha256(owner) + validated id
		if err == nil {
			return &pinnedFile{File: f, cache: c, key: key}, nil
		}
		// File vanished or unreadable: drop entry & fall back to upstream.
		c.releasePin(key)
		c.Invalidate(owner, id)
	}

	rc, err := c.upstream.Get(ctx, owner, id)
	if err != nil {
		return nil, err
	}
	data, rErr := io.ReadAll(io.LimitReader(rc, blobstore.MaxBlobSizeBytes+1))
	_ = rc.Close()
	if rErr != nil {
		return nil, rErr
	}
	if int64(len(data)) > blobstore.MaxBlobSizeBytes {
		return nil, blobstore.ErrTooLarge
	}
	_ = c.storeLocal(owner, id, data)
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (c *ChunkCache) storeLocal(owner, id string, data []byte) error {
	size := int64(len(data))
	if c.maxBytes <= 0 || size > c.maxBytes {
		return nil
	}
	key, oh, rel := c.keyAndRel(owner, id)
	ownerDir := filepath.Join(c.dir, oh)
	if err := os.MkdirAll(ownerDir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Join(c.dir, ".tmp"), "chunk-*")
	if err != nil {
		return err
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
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(c.dir, rel)); err != nil {
		return err
	}
	cleanup = false

	c.mu.Lock()
	if existing, ok := c.entries[key]; ok {
		c.curBytes -= existing.size
		existing.size = size
		c.curBytes += size
		c.lru.MoveToFront(existing.elem)
	} else {
		ent := &cacheEntry{key: key, relPath: rel, size: size}
		ent.elem = c.lru.PushFront(ent)
		c.entries[key] = ent
		c.curBytes += size
	}
	c.evictLocked()
	c.mu.Unlock()
	return nil
}

func (c *ChunkCache) evictLocked() {
	if c.maxBytes < 0 {
		return
	}
	for c.curBytes > c.maxBytes {
		var victim *cacheEntry
		for e := c.lru.Back(); e != nil; e = e.Prev() {
			cand := e.Value.(*cacheEntry)
			if cand.inUse == 0 {
				victim = cand
				break
			}
		}
		if victim == nil {
			// All entries currently pinned by readers.
			return
		}
		c.lru.Remove(victim.elem)
		delete(c.entries, victim.key)
		c.curBytes -= victim.size
		c.evictions++
		_ = os.Remove(filepath.Join(c.dir, victim.relPath))
	}
}

func (c *ChunkCache) releasePin(key string) {
	c.mu.Lock()
	if ent, ok := c.entries[key]; ok && ent.inUse > 0 {
		ent.inUse--
	}
	c.evictLocked()
	c.mu.Unlock()
}

type pinnedFile struct {
	*os.File
	cache *ChunkCache
	key   string
	once  sync.Once
}

func (p *pinnedFile) Close() error {
	err := p.File.Close()
	p.once.Do(func() {
		p.cache.releasePin(p.key)
	})
	return err
}
