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

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// verifyDBChainConsistency checks whether (sandboxID, kind, seq, manifestHash, parentHash)
// matches a completed checkpoint row in the database and agrees with adjacent recorded
// checkpoints in the (sandbox_id, scope, seq) chain.
func verifyDBChainConsistency(
	ctx context.Context,
	q rowQuerier,
	sandboxID string,
	kind ScopeKind,
	seq uint64,
	manifestHash, parentHash string,
) (listed bool, err error) {
	var dbHash, dbParent string
	err = q.QueryRowContext(
		ctx,
		`SELECT manifest_sha256, parent_manifest_hash
		 FROM checkpoints
		 WHERE sandbox_id = ? AND scope = ? AND seq = ? AND status = 'completed'`,
		sandboxID, string(kind), int64(seq), //nolint:gosec // seq >= 1
	).Scan(&dbHash, &dbParent)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if dbHash != manifestHash {
		return false, fmt.Errorf("%w: seq %d manifest hash %s != DB record %s", ErrForkDetected, seq, manifestHash, dbHash)
	}
	if dbParent != parentHash {
		return false, fmt.Errorf("%w: seq %d parent hash %s != DB record %s", ErrForkDetected, seq, parentHash, dbParent)
	}

	if seq > 1 {
		var prevHash string
		pErr := q.QueryRowContext(
			ctx,
			`SELECT manifest_sha256
			 FROM checkpoints
			 WHERE sandbox_id = ? AND scope = ? AND seq = ? AND status = 'completed'`,
			sandboxID, string(kind), int64(seq-1), //nolint:gosec // seq > 1
		).Scan(&prevHash)
		if pErr == nil {
			if prevHash != parentHash {
				return false, fmt.Errorf("%w: seq %d parent %s != DB seq %d hash %s", ErrForkDetected, seq, parentHash, seq-1, prevHash)
			}
		} else if !errors.Is(pErr, sql.ErrNoRows) {
			return false, pErr
		}
	}

	var nextParent string
	nErr := q.QueryRowContext(
		ctx,
		`SELECT parent_manifest_hash
		 FROM checkpoints
		 WHERE sandbox_id = ? AND scope = ? AND seq = ? AND status = 'completed'`,
		sandboxID, string(kind), int64(seq+1), //nolint:gosec // seq >= 1
	).Scan(&nextParent)
	if nErr == nil {
		if nextParent != "" && nextParent != manifestHash {
			return false, fmt.Errorf("%w: DB seq %d parent %s != seq %d hash %s", ErrForkDetected, seq+1, nextParent, seq, manifestHash)
		}
	} else if !errors.Is(nErr, sql.ErrNoRows) {
		return false, nErr
	}

	return true, nil
}

// Check validates (seq, manifestHash, parentHash) against any persisted watermark
// and recorded checkpoint chain without mutating SQLite, allowing callers to fail
// fast before downloading blobs.
//
// Deliberate time-travel to an older checkpoint (seq < highest_seq) is permitted
// when the checkpoint is listed in the database for (sandboxID, kind) with a
// matching manifest hash and consistent seq/parent chain. Unlisted or inconsistent
// older manifests are rejected with ErrRollbackDetected / ErrForkDetected unless force == true.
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

	chainListed, chainErr := verifyDBChainConsistency(ctx, w.st.DB(), sandboxID, kind, seq, manifestHash, parentHash)
	if chainErr != nil && !force {
		return chainErr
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
		if chainErr == nil && chainListed {
			return nil
		}
		if !force {
			if chainErr != nil {
				return chainErr
			}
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
// watermark and DB checkpoint chain for (sandboxID, kind):
//   - seq < highest_seq is permitted without force only if listed in `checkpoints`
//     with matching hash and consistent chain; otherwise rejected with ErrRollbackDetected
//     / ErrForkDetected unless force == true. Never lowers `highest_seq`.
//   - seq == highest_seq with a different manifestHash is rejected with ErrForkDetected unless force == true.
//   - seq > highest_seq advances the watermark (and if seq == highest_seq+1 and parentHash != "", verifies parentHash == stored_hash unless force == true).
//   - Whenever force == true is used, an immutable audit row (`outcome = 'forced'`) is written in the same transaction.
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
		chainListed, chainErr := verifyDBChainConsistency(ctx, tx, sandboxID, kind, seq, manifestHash, parentHash)
		if chainErr != nil && !force {
			return chainErr
		}

		var curSeq int64
		var curHash string
		err := tx.QueryRowContext(
			ctx,
			`SELECT highest_seq, manifest_hash FROM manifest_watermarks WHERE sandbox_id = ? AND kind = ?`,
			sandboxID, string(kind),
		).Scan(&curSeq, &curHash)

		if errors.Is(err, sql.ErrNoRows) {
			if force {
				action := "manifest.restore_forced"
				if chainErr != nil {
					action = "manifest.fork_override"
				}
				if aErr := insertForceAudit(ctx, tx, actor, ownerID, sandboxID, kind, action, 0, seq, "", manifestHash, now); aErr != nil {
					return aErr
				}
			}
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
			if chainErr == nil && chainListed {
				if force {
					return insertForceAudit(ctx, tx, actor, ownerID, sandboxID, kind, "manifest.restore_forced", highest, seq, curHash, manifestHash, now)
				}
				return nil
			}
			if !force {
				if chainErr != nil {
					return chainErr
				}
				return fmt.Errorf("%w: seq %d < highest %d for %s/%s", ErrRollbackDetected, seq, highest, sandboxID, kind)
			}
			action := "manifest.rollback_override"
			if chainErr != nil {
				action = "manifest.fork_override"
			}
			// Never lower highest_seq so newer checkpoints stay protected against store rollback.
			return insertForceAudit(ctx, tx, actor, ownerID, sandboxID, kind, action, highest, seq, curHash, manifestHash, now)

		case seq == highest:
			if manifestHash == curHash {
				if force {
					action := "manifest.restore_forced"
					if chainErr != nil {
						action = "manifest.fork_override"
					}
					return insertForceAudit(ctx, tx, actor, ownerID, sandboxID, kind, action, highest, seq, curHash, manifestHash, now)
				}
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
			if force {
				action := "manifest.restore_forced"
				if (seq == highest+1 && parentHash != "" && parentHash != curHash) || chainErr != nil {
					action = "manifest.fork_override"
				}
				if err := insertForceAudit(ctx, tx, actor, ownerID, sandboxID, kind, action, highest, seq, curHash, manifestHash, now); err != nil {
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
