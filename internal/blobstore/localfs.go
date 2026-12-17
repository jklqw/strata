package blobstore

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

const (
	defaultListPageSize = 1000
	localStripeCount    = 256
)

// LocalFSOption configures LocalFS behavior.
type LocalFSOption func(*LocalFS) error

// WithListPageSize sets the maximum number of IDs returned per List call.
func WithListPageSize(n int) LocalFSOption {
	return func(l *LocalFS) error {
		if n <= 0 {
			return fmt.Errorf("%w: list page size must be > 0", ErrInvalidInput)
		}
		l.listPageSize = n
		return nil
	}
}

// LocalFS implements BlobStore over an os.Root-confined local directory tree
// with sharded ab/cd/<id> paths, 0700/0600 permissions, and fsynced atomic puts.
type LocalFS struct {
	root         *os.Root
	listPageSize int
	stripes      [localStripeCount]sync.Mutex
}

// NewLocalFS initializes a LocalFS store rooted at baseDir.
func NewLocalFS(baseDir string, opts ...LocalFSOption) (*LocalFS, error) {
	if strings.TrimSpace(baseDir) == "" {
		return nil, fmt.Errorf("%w: baseDir must not be empty", ErrInvalidInput)
	}
	clean := filepath.Clean(baseDir)
	if info, err := os.Lstat(clean); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return nil, fmt.Errorf("%w: baseDir must be a non-symlink directory", ErrInvalidInput)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("blobstore: stat baseDir: %w", err)
	}

	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, fmt.Errorf("blobstore: create baseDir: %w", err)
	}
	if err := os.Chmod(clean, 0o700); err != nil { // #nosec G302 -- baseDir is a directory requiring 0700 owner-only access
		return nil, fmt.Errorf("blobstore: chmod baseDir: %w", err)
	}

	root, err := os.OpenRoot(clean)
	if err != nil {
		return nil, fmt.Errorf("blobstore: open root: %w", err)
	}

	l := &LocalFS{
		root:         root,
		listPageSize: defaultListPageSize,
	}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(l); err != nil {
			_ = root.Close()
			return nil, err
		}
	}
	if err := l.ensureDirChain("owners"); err != nil {
		_ = root.Close()
		return nil, err
	}
	return l, nil
}

// Close releases the underlying os.Root handle.
func (l *LocalFS) Close() error {
	if l.root == nil {
		return nil
	}
	return l.root.Close()
}

// Check returns the subset of ids missing from owner's namespace.
func (l *LocalFS) Check(ctx context.Context, owner string, ids []string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ns, err := OwnerNamespace(owner)
	if err != nil {
		return nil, err
	}
	missing := make([]string, 0)
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := ValidateBlobID(id); err != nil {
			return nil, err
		}
		rel := blobRelPath(ns, id)
		info, statErr := l.root.Lstat(rel)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				missing = append(missing, id)
				continue
			}
			return nil, fmt.Errorf("blobstore: stat blob %s: %w", id, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: non-regular entry at blob %s", ErrFatal, id)
		}
	}
	return missing, nil
}

// Stat returns the stored byte size of (owner, id) without reading its contents.
func (l *LocalFS) Stat(ctx context.Context, owner, id string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ns, err := OwnerNamespace(owner)
	if err != nil {
		return 0, err
	}
	if err := ValidateBlobID(id); err != nil {
		return 0, err
	}
	info, err := l.root.Lstat(blobRelPath(ns, id))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, fmt.Errorf("%w: blob %s missing", ErrNotFound, id)
		}
		return 0, fmt.Errorf("blobstore: stat blob %s: %w", id, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: non-regular entry at blob %s", ErrFatal, id)
	}
	return info.Size(), nil
}

// Put writes a blob atomically (temp file + fsync + rename + dir fsync).
// Identical re-puts succeed idempotently; differing content returns ErrConflict.
func (l *LocalFS) Put(ctx context.Context, owner, id string, r io.Reader, size int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ns, err := OwnerNamespace(owner)
	if err != nil {
		return err
	}
	if err := ValidateBlobID(id); err != nil {
		return err
	}
	if r == nil {
		return fmt.Errorf("%w: %w: reader must not be nil", ErrFatal, ErrInvalidInput)
	}
	if size < 0 {
		return fmt.Errorf("%w: %w: size must be >= 0", ErrFatal, ErrInvalidInput)
	}
	if size > MaxBlobSizeBytes {
		return fmt.Errorf("%w: %w: size %d exceeds %d", ErrFatal, ErrTooLarge, size, MaxBlobSizeBytes)
	}

	tmpDirRel := path.Join("owners", ns, "tmp")
	if err := l.ensureDirChain(tmpDirRel); err != nil {
		return err
	}

	tmpName, err := randomTmpName(id)
	if err != nil {
		return err
	}
	tmpRel := path.Join(tmpDirRel, tmpName)

	tmpFile, err := l.root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("blobstore: create temp blob: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if cleanupTmp {
			_ = l.root.Remove(tmpRel)
		}
	}()

	hasher := sha256.New()
	limited := &ctxReader{ctx: ctx, r: io.LimitReader(r, size+1)}
	n, copyErr := io.Copy(io.MultiWriter(tmpFile, hasher), limited)
	if copyErr != nil {
		return copyErr
	}
	if n > size {
		if n > MaxBlobSizeBytes || size == MaxBlobSizeBytes {
			return fmt.Errorf("%w: %w: stream exceeded %d bytes", ErrFatal, ErrTooLarge, MaxBlobSizeBytes)
		}
		return fmt.Errorf("%w: %w: stream exceeded declared size %d", ErrFatal, ErrInvalidInput, size)
	}
	if n < size {
		return fmt.Errorf("%w: %w: short stream (%d < %d)", ErrFatal, ErrInvalidInput, n, size)
	}

	if err := tmpFile.Sync(); err != nil {
		return fmt.Errorf("blobstore: fsync temp blob: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return fmt.Errorf("blobstore: close temp blob: %w", err)
	}
	tmpFile = nil

	if err := ctx.Err(); err != nil {
		return err
	}

	incomingDigest := hasher.Sum(nil)

	mu := l.stripeLock(owner, id)
	mu.Lock()
	defer mu.Unlock()

	targetRel := blobRelPath(ns, id)
	if info, statErr := l.root.Lstat(targetRel); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: unexpected non-regular file at blob %s", ErrFatal, id)
		}
		if info.Size() != size {
			return fmt.Errorf("%w: blob %s exists with size %d (incoming %d)", ErrConflict, id, info.Size(), size)
		}
		existingDigest, digestErr := l.hashExistingBlob(targetRel)
		if digestErr != nil {
			return digestErr
		}
		if bytes.Equal(existingDigest, incomingDigest) {
			return nil
		}
		return fmt.Errorf("%w: blob %s exists with different content", ErrConflict, id)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("blobstore: stat target blob: %w", statErr)
	}

	shardDirRel := path.Join("owners", ns, "blobs", id[0:2], id[2:4])
	if err := l.ensureDirChain(shardDirRel); err != nil {
		return err
	}
	if err := l.root.Rename(tmpRel, targetRel); err != nil {
		return fmt.Errorf("blobstore: commit blob %s: %w", id, err)
	}
	cleanupTmp = false
	if err := l.fsyncDir(shardDirRel); err != nil {
		return fmt.Errorf("blobstore: fsync shard dir: %w", err)
	}
	return nil
}

// Get opens (owner, id) for streaming or returns ErrNotFound.
func (l *LocalFS) Get(ctx context.Context, owner, id string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ns, err := OwnerNamespace(owner)
	if err != nil {
		return nil, err
	}
	if err := ValidateBlobID(id); err != nil {
		return nil, err
	}

	rel := blobRelPath(ns, id)
	linfo, err := l.root.Lstat(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return nil, fmt.Errorf("blobstore: lstat blob %s: %w", id, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: non-regular blob %s", ErrFatal, id)
	}
	if linfo.Size() > MaxBlobSizeBytes {
		return nil, fmt.Errorf("%w: stored blob %s exceeds %d bytes", ErrTooLarge, id, MaxBlobSizeBytes)
	}

	f, err := l.root.Open(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		return nil, fmt.Errorf("blobstore: open blob %s: %w", id, err)
	}
	finfo, err := f.Stat()
	if err != nil || !os.SameFile(linfo, finfo) || !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%w: blob %s changed during open", ErrFatal, id)
	}
	return &boundedFileReader{
		f:         f,
		remaining: MaxBlobSizeBytes,
	}, nil
}

// Delete removes (owner, id) idempotently.
func (l *LocalFS) Delete(ctx context.Context, owner, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	ns, err := OwnerNamespace(owner)
	if err != nil {
		return err
	}
	if err := ValidateBlobID(id); err != nil {
		return err
	}

	mu := l.stripeLock(owner, id)
	mu.Lock()
	defer mu.Unlock()

	rel := blobRelPath(ns, id)
	if err := l.root.Remove(rel); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("blobstore: delete blob %s: %w", id, err)
	}
	shardDirRel := path.Join("owners", ns, "blobs", id[0:2], id[2:4])
	_ = l.fsyncDir(shardDirRel)
	return nil
}

// List enumerates sorted blob IDs for owner matching prefix after cursor.
func (l *LocalFS) List(ctx context.Context, owner, prefix, cursor string) ([]string, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	ns, err := OwnerNamespace(owner)
	if err != nil {
		return nil, "", err
	}
	if err := ValidatePrefix(prefix); err != nil {
		return nil, "", err
	}
	if err := ValidateCursor(cursor); err != nil {
		return nil, "", err
	}

	blobsRoot := path.Join("owners", ns, "blobs")
	l1Names, err := l.readSortedDirNames(blobsRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", nil
		}
		return nil, "", err
	}

	var results []string
	limit := l.listPageSize

	for _, ab := range l1Names {
		if err := ctx.Err(); err != nil {
			return nil, "", err
		}
		if len(ab) != 2 || !isLowerHex(ab) {
			continue
		}
		if !shardMatchesPrefixAndCursor(ab, prefix, cursor, 2) {
			continue
		}

		l1Rel := path.Join(blobsRoot, ab)
		l2Names, err := l.readSortedDirNames(l1Rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, "", err
		}

		for _, cd := range l2Names {
			if err := ctx.Err(); err != nil {
				return nil, "", err
			}
			if len(cd) != 2 || !isLowerHex(cd) {
				continue
			}
			if !shardMatchesPrefixAndCursor(ab+cd, prefix, cursor, 4) {
				continue
			}

			l2Rel := path.Join(l1Rel, cd)
			entries, err := l.readSortedDirNames(l2Rel)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return nil, "", err
			}

			for _, name := range entries {
				if ValidateBlobID(name) != nil {
					continue
				}
				if !strings.HasPrefix(name, prefix) {
					continue
				}
				if cursor != "" && name <= cursor {
					continue
				}
				results = append(results, name)
				if len(results) > limit {
					page := results[:limit]
					return page, page[len(page)-1], nil
				}
			}
		}
	}

	return results, "", nil
}

// Usage returns total stored blob bytes in owner's namespace (excluding tmp/).
func (l *LocalFS) Usage(ctx context.Context, owner string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	ns, err := OwnerNamespace(owner)
	if err != nil {
		return 0, err
	}
	blobsRoot := path.Join("owners", ns, "blobs")
	l1Names, err := l.readSortedDirNames(blobsRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}

	var total int64
	for _, ab := range l1Names {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if len(ab) != 2 || !isLowerHex(ab) {
			continue
		}
		l1Rel := path.Join(blobsRoot, ab)
		l2Names, err := l.readSortedDirNames(l1Rel)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return 0, err
		}
		for _, cd := range l2Names {
			l2Rel := path.Join(l1Rel, cd)
			d, err := l.root.Open(l2Rel)
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				return 0, fmt.Errorf("blobstore: open shard %s: %w", l2Rel, err)
			}
			entries, readErr := d.ReadDir(-1)
			_ = d.Close()
			if readErr != nil {
				return 0, fmt.Errorf("blobstore: readdir %s: %w", l2Rel, readErr)
			}
			for _, ent := range entries {
				if ValidateBlobID(ent.Name()) != nil || !ent.Type().IsRegular() {
					continue
				}
				info, infoErr := ent.Info()
				if infoErr != nil {
					if errors.Is(infoErr, os.ErrNotExist) {
						continue
					}
					return 0, fmt.Errorf("blobstore: stat %s: %w", ent.Name(), infoErr)
				}
				total += info.Size()
			}
		}
	}
	return total, nil
}

func (l *LocalFS) hashExistingBlob(rel string) ([]byte, error) {
	f, err := l.root.Open(rel)
	if err != nil {
		return nil, fmt.Errorf("blobstore: open existing blob: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, MaxBlobSizeBytes+1)); err != nil {
		return nil, fmt.Errorf("blobstore: read existing blob: %w", err)
	}
	return h.Sum(nil), nil
}

func (l *LocalFS) ensureDirChain(rel string) error {
	parts := strings.Split(path.Clean(rel), "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		parent := cur
		if cur == "" {
			cur = p
		} else {
			cur = cur + "/" + p
		}
		if _, err := l.root.Lstat(cur); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("blobstore: lstat dir %s: %w", cur, err)
		}
		if err := l.root.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("blobstore: mkdir %s: %w", cur, err)
		}
		if parent == "" {
			_ = l.fsyncDir(".")
		} else {
			_ = l.fsyncDir(parent)
		}
	}
	return nil
}

func (l *LocalFS) fsyncDir(rel string) error {
	d, err := l.root.Open(rel)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

func (l *LocalFS) readSortedDirNames(rel string) ([]string, error) {
	d, err := l.root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = d.Close() }()
	entries, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

func (l *LocalFS) stripeLock(owner, id string) *sync.Mutex {
	h := fnv.New32a()
	_, _ = h.Write([]byte(owner))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(id))
	return &l.stripes[h.Sum32()%localStripeCount]
}

func blobRelPath(ns, id string) string {
	return path.Join("owners", ns, "blobs", ShardRelPath(id))
}

func shardMatchesPrefixAndCursor(shardHex, prefix, cursor string, width int) bool {
	if len(prefix) > 0 {
		cmpLen := min(len(prefix), width)
		if shardHex[:cmpLen] != prefix[:cmpLen] {
			return false
		}
	}
	if len(cursor) >= width && shardHex < cursor[:width] {
		return false
	}
	return true
}

func randomTmpName(id string) (string, error) {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", fmt.Errorf("blobstore: random tmp name: %w", err)
	}
	return id + "-" + hex.EncodeToString(rnd[:]) + ".tmp", nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(p)
	if err == nil && c.ctx.Err() != nil {
		return n, c.ctx.Err()
	}
	return n, err
}

type boundedFileReader struct {
	f         *os.File
	remaining int64
}

func (b *boundedFileReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var extra [1]byte
		n, err := b.f.Read(extra[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: blob exceeded %d bytes", ErrTooLarge, MaxBlobSizeBytes)
		}
		if err != nil {
			return 0, err
		}
		return 0, io.EOF
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.f.Read(p)
	b.remaining -= int64(n)
	return n, err
}

func (b *boundedFileReader) Close() error {
	return b.f.Close()
}
