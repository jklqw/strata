// Package snapshot scans per-sandbox Upper/Home directories safely using
// descriptor-rooted openat2 traversal, sparse extent detection, cgroup
// consistency modes, and a crash-safe SQLite local file index.
package snapshot

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/store"
)

// FileIndexRecord stores the cached metadata and extent/chunk list for a single file.
// All five trust-anchor attributes (Dev, Ino, Size, MtimeNs, CtimeNs) must match
// to reuse Extents without re-hashing.
type FileIndexRecord struct {
	Path    []byte
	Dev     uint64
	Ino     uint64
	Size    int64
	MtimeNs int64
	CtimeNs int64
	Extents []manifest.Extent
}

// IndexBatch captures pending index additions/updates and deletions computed
// during a scan, applied atomically only after chunks are durable in BlobStore.
type IndexBatch struct {
	Upserts []FileIndexRecord
	Deletes [][]byte
}

// FileIndexStore persists per-(sandbox, kind, path) file index entries in SQLite.
type FileIndexStore struct {
	st *store.Store
}

// NewFileIndexStore constructs a FileIndexStore backed by st.
func NewFileIndexStore(st *store.Store) (*FileIndexStore, error) {
	if st == nil {
		return nil, fmt.Errorf("%w: sqlite store is required", ErrInvalidConfig)
	}
	return &FileIndexStore{st: st}, nil
}

// LoadAll returns all cached FileIndexRecords for (sandboxID, kind) keyed by raw string(path).
func (s *FileIndexStore) LoadAll(ctx context.Context, sandboxID string, kind manifest.ScopeKind) (map[string]FileIndexRecord, error) {
	if err := manifest.ValidateScopeKind(kind); err != nil {
		return nil, err
	}
	rows, err := s.st.DB().QueryContext(
		ctx,
		`SELECT path, dev, ino, size, mtime_ns, ctime_ns, extents_json
		 FROM snapshot_file_index
		 WHERE sandbox_id = ? AND kind = ?`,
		sandboxID, string(kind),
	)
	if err != nil {
		return nil, fmt.Errorf("snapshot: query file index: %w", err)
	}
	defer func() { _ = rows.Close() }()

	out := make(map[string]FileIndexRecord)
	for rows.Next() {
		var (
			rec         FileIndexRecord
			devI, inoI  int64
			extentsJSON []byte
		)
		if err := rows.Scan(&rec.Path, &devI, &inoI, &rec.Size, &rec.MtimeNs, &rec.CtimeNs, &extentsJSON); err != nil {
			return nil, fmt.Errorf("snapshot: scan file index row: %w", err)
		}
		if devI < 0 || inoI < 0 {
			continue
		}
		rec.Dev = uint64(devI)
		rec.Ino = uint64(inoI)
		if len(extentsJSON) > 0 {
			if err := json.Unmarshal(extentsJSON, &rec.Extents); err != nil {
				// Corrupt cached row: skip so scanner re-hashes safely.
				continue
			}
		}
		out[string(rec.Path)] = rec
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("snapshot: iterate file index: %w", err)
	}
	return out, nil
}

// ApplyBatch commits upserts and deletes atomically in one SQLite transaction.
func (s *FileIndexStore) ApplyBatch(ctx context.Context, sandboxID string, kind manifest.ScopeKind, batch IndexBatch) error {
	if err := manifest.ValidateScopeKind(kind); err != nil {
		return err
	}
	if len(batch.Upserts) == 0 && len(batch.Deletes) == 0 {
		return nil
	}
	now := time.Now().UTC().UnixNano()
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		for _, p := range batch.Deletes {
			if _, err := tx.ExecContext(
				ctx,
				`DELETE FROM snapshot_file_index WHERE sandbox_id = ? AND kind = ? AND path = ?`,
				sandboxID, string(kind), p,
			); err != nil {
				return fmt.Errorf("snapshot: delete index entry: %w", err)
			}
		}
		for _, rec := range batch.Upserts {
			extRaw, err := json.Marshal(rec.Extents)
			if err != nil {
				return fmt.Errorf("snapshot: marshal extents: %w", err)
			}
			if _, err := tx.ExecContext(
				ctx,
				`INSERT INTO snapshot_file_index
				   (sandbox_id, kind, path, dev, ino, size, mtime_ns, ctime_ns, extents_json, updated_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				 ON CONFLICT(sandbox_id, kind, path) DO UPDATE SET
				   dev = excluded.dev,
				   ino = excluded.ino,
				   size = excluded.size,
				   mtime_ns = excluded.mtime_ns,
				   ctime_ns = excluded.ctime_ns,
				   extents_json = excluded.extents_json,
				   updated_at = excluded.updated_at`,
				sandboxID, string(kind), rec.Path,
				int64(rec.Dev), int64(rec.Ino), rec.Size, //nolint:gosec // dev/ino fit in SQLite signed 64-bit integer
				rec.MtimeNs, rec.CtimeNs, extRaw, now,
			); err != nil {
				return fmt.Errorf("snapshot: upsert index entry: %w", err)
			}
		}
		return nil
	})
}

// Clear removes all cached file index entries for (sandboxID, kind).
func (s *FileIndexStore) Clear(ctx context.Context, sandboxID string, kind manifest.ScopeKind) error {
	if err := manifest.ValidateScopeKind(kind); err != nil {
		return err
	}
	_, err := s.st.DB().ExecContext(
		ctx,
		`DELETE FROM snapshot_file_index WHERE sandbox_id = ? AND kind = ?`,
		sandboxID, string(kind),
	)
	return err
}
