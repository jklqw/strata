package manifest

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/store"
)

// Watermark records the highest accepted manifest sequence and hash for (sandbox_id, kind).
type Watermark struct {
	SandboxID    string
	Kind         ScopeKind
	HighestSeq   uint64
	ManifestHash string
	UpdatedAt    time.Time
}

// WatermarkStore persists and enforces monotonic manifest rollback/fork protection
// in SQLite (`manifest_watermarks` + `audit`).
type WatermarkStore struct {
	st *store.Store
}

// NewWatermarkStore returns a WatermarkStore backed by st.
func NewWatermarkStore(st *store.Store) (*WatermarkStore, error) {
	if st == nil {
		return nil, fmt.Errorf("%w: sqlite store is required", ErrInvalidManifest)
	}
	return &WatermarkStore{st: st}, nil
}

// Get returns the current persisted watermark for (sandboxID, kind), or sql.ErrNoRows if none.
func (w *WatermarkStore) Get(ctx context.Context, sandboxID string, kind ScopeKind) (Watermark, error) {
	if err := validateIDToken(sandboxID); err != nil {
		return Watermark{}, err
	}
	if err := ValidateScopeKind(kind); err != nil {
		return Watermark{}, err
	}
	var seq int64
	var hash string
	var updatedNs int64
	err := w.st.DB().QueryRowContext(
		ctx,
		`SELECT highest_seq, manifest_hash, updated_at FROM manifest_watermarks WHERE sandbox_id = ? AND kind = ?`,
		sandboxID, string(kind),
	).Scan(&seq, &hash, &updatedNs)
	if err != nil {
		return Watermark{}, err
	}
	return Watermark{
		SandboxID:    sandboxID,
		Kind:         kind,
		HighestSeq:   uint64(seq), //nolint:gosec // seq >= 1
		ManifestHash: hash,
		UpdatedAt:    time.Unix(0, updatedNs).UTC(),
	}, nil
}

// Check validates (seq, manifestHash, parentHash) against any persisted watermark
// without mutating SQLite, allowing callers to fail fast before downloading blobs.
func (w *WatermarkStore) Check(
	ctx context.Context,
	sandboxID string,
	kind ScopeKind,
	seq uint64,
	manifestHash, parentHash string,
	force bool,
) error {
	if err := validateIDToken(sandboxID); err != nil {
		return err
	}
	if err := ValidateScopeKind(kind); err != nil {
		return err
	}
	if seq == 0 {
		return fmt.Errorf("%w: seq must be >= 1", ErrInvalidManifest)
	}
	if err := blobstore.ValidateBlobID(manifestHash); err != nil {
		return fmt.Errorf("%w: invalid manifest hash: %w", ErrInvalidManifest, err)
	}
	if parentHash != "" {
		if err := blobstore.ValidateBlobID(parentHash); err != nil {
			return fmt.Errorf("%w: invalid parent hash: %w", ErrInvalidManifest, err)
		}
	}

	cur, err := w.Get(ctx, sandboxID, kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	switch {
	case seq < cur.HighestSeq:
		if !force {
			return fmt.Errorf("%w: seq %d < highest %d for %s/%s", ErrRollbackDetected, seq, cur.HighestSeq, sandboxID, kind)
		}
	case seq == cur.HighestSeq:
		if manifestHash != cur.ManifestHash && !force {
			return fmt.Errorf("%w: seq %d hash %s != accepted %s", ErrForkDetected, seq, manifestHash, cur.ManifestHash)
		}
	default:
		if seq == cur.HighestSeq+1 && parentHash != "" && parentHash != cur.ManifestHash && !force {
			return fmt.Errorf("%w: seq %d parent %s != accepted seq %d hash %s", ErrForkDetected, seq, parentHash, cur.HighestSeq, cur.ManifestHash)
		}
	}
	return nil
}

// VerifyAndAdvance atomically validates (seq, manifestHash) against the persisted
// watermark for (sandboxID, kind):
//   - seq < highest_seq is rejected with ErrRollbackDetected unless force == true.
//   - seq == highest_seq with a different manifestHash is rejected with ErrForkDetected unless force == true.
//   - seq > highest_seq advances the watermark (and if seq == highest_seq+1 and parentHash != "", verifies parentHash == stored_hash unless force == true).
//   - Whenever force == true overrides a rollback or fork, an immutable audit row is written in the same transaction.
func (w *WatermarkStore) VerifyAndAdvance(
	ctx context.Context,
	sandboxID, ownerID string,
	kind ScopeKind,
	seq uint64,
	manifestHash, parentHash string,
	force bool,
	actor string,
) error {
	if err := validateIDToken(sandboxID); err != nil {
		return err
	}
	if err := ValidateScopeKind(kind); err != nil {
		return err
	}
	if seq == 0 {
		return fmt.Errorf("%w: seq must be >= 1", ErrInvalidManifest)
	}
	if err := blobstore.ValidateBlobID(manifestHash); err != nil {
		return fmt.Errorf("%w: invalid manifest hash: %w", ErrInvalidManifest, err)
	}
	if parentHash != "" {
		if err := blobstore.ValidateBlobID(parentHash); err != nil {
			return fmt.Errorf("%w: invalid parent hash: %w", ErrInvalidManifest, err)
		}
	}
	if actor == "" {
		actor = "system"
	}

	now := time.Now().UTC().UnixNano()
	return w.st.Tx(ctx, func(tx *sql.Tx) error {
		var curSeq int64
		var curHash string
		err := tx.QueryRowContext(
			ctx,
			`SELECT highest_seq, manifest_hash FROM manifest_watermarks WHERE sandbox_id = ? AND kind = ?`,
			sandboxID, string(kind),
		).Scan(&curSeq, &curHash)

		if errors.Is(err, sql.ErrNoRows) {
			_, insErr := tx.ExecContext(
				ctx,
				`INSERT INTO manifest_watermarks (sandbox_id, kind, highest_seq, manifest_hash, updated_at) VALUES (?, ?, ?, ?, ?)`,
				sandboxID, string(kind), int64(seq), manifestHash, now, //nolint:gosec // seq is positive uint64
			)
			return insErr
		}
		if err != nil {
			return err
		}

		highest := uint64(curSeq) //nolint:gosec // seq >= 1
		switch {
		case seq < highest:
			if !force {
				return fmt.Errorf("%w: seq %d < highest %d for %s/%s", ErrRollbackDetected, seq, highest, sandboxID, kind)
			}
			if err := insertForceAudit(ctx, tx, actor, ownerID, sandboxID, kind, "manifest.rollback_override", highest, seq, curHash, manifestHash, now); err != nil {
				return err
			}
			_, updErr := tx.ExecContext(
				ctx,
				`UPDATE manifest_watermarks SET highest_seq = ?, manifest_hash = ?, updated_at = ? WHERE sandbox_id = ? AND kind = ?`,
				int64(seq), manifestHash, now, sandboxID, string(kind), //nolint:gosec // seq >= 1
			)
			return updErr

		case seq == highest:
			if manifestHash == curHash {
				return nil
			}
			if !force {
				return fmt.Errorf("%w: seq %d hash %s != accepted %s", ErrForkDetected, seq, manifestHash, curHash)
			}
			if err := insertForceAudit(ctx, tx, actor, ownerID, sandboxID, kind, "manifest.fork_override", highest, seq, curHash, manifestHash, now); err != nil {
				return err
			}
			_, updErr := tx.ExecContext(
				ctx,
				`UPDATE manifest_watermarks SET manifest_hash = ?, updated_at = ? WHERE sandbox_id = ? AND kind = ?`,
				manifestHash, now, sandboxID, string(kind),
			)
			return updErr

		default:
			// seq > highest: verify parent link if consecutive and parentHash provided.
			if seq == highest+1 && parentHash != "" && parentHash != curHash && !force {
				return fmt.Errorf("%w: seq %d parent %s != accepted seq %d hash %s", ErrForkDetected, seq, parentHash, highest, curHash)
			}
			if seq == highest+1 && parentHash != "" && parentHash != curHash && force {
				if err := insertForceAudit(ctx, tx, actor, ownerID, sandboxID, kind, "manifest.fork_override", highest, seq, curHash, manifestHash, now); err != nil {
					return err
				}
			}
			_, updErr := tx.ExecContext(
				ctx,
				`UPDATE manifest_watermarks SET highest_seq = ?, manifest_hash = ?, updated_at = ? WHERE sandbox_id = ? AND kind = ?`,
				int64(seq), manifestHash, now, sandboxID, string(kind), //nolint:gosec // seq >= 1
			)
			return updErr
		}
	})
}

func insertForceAudit(
	ctx context.Context,
	tx *sql.Tx,
	actor, ownerID, sandboxID string,
	kind ScopeKind,
	action string,
	prevSeq, newSeq uint64,
	prevHash, newHash string,
	createdAt int64,
) error {
	details, _ := json.Marshal(map[string]any{
		"kind":      kind,
		"prev_seq":  prevSeq,
		"new_seq":   newSeq,
		"prev_hash": prevHash,
		"new_hash":  newHash,
	})
	_, err := tx.ExecContext(
		ctx,
		`INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
		 VALUES (?, ?, ?, ?, ?, 'forced', ?, ?)`,
		actor, ownerID, sandboxID, action, string(kind), string(details), createdAt,
	)
	return err
}
