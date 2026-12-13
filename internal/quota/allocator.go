package quota

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Allocation represents the persistent dual project ID record for a sandbox.
type Allocation struct {
	SandboxID     string
	ProjIDSys     uint32
	ProjIDHome    uint32
	LastThreshold int
	AllocatedAt   time.Time
}

// Allocate reserves a persistent, unique pair (proj_id_sys, proj_id_home) for sandboxID.
// Calling Allocate twice for the same sandboxID is idempotent.
// IDs remain reserved across stops and soft deletes, and are only released on purge.
func (m *Manager) Allocate(ctx context.Context, sandboxID string) (uint32, uint32, error) {
	if sandboxID == "" {
		return 0, 0, fmt.Errorf("%w: empty sandbox id", ErrInvalidConfig)
	}
	var sysID, homeID uint32
	err := m.db.Tx(ctx, func(tx *sql.Tx) error {
		var existingSys, existingHome int64
		err := tx.QueryRowContext(ctx,
			`SELECT proj_id_sys, proj_id_home FROM quota_allocations WHERE sandbox_id = ?`,
			sandboxID,
		).Scan(&existingSys, &existingHome)
		if err == nil {
			sysID = uint32(max(existingSys, 0))   // #nosec G115 -- DB check constraint ensures positive uint32 range
			homeID = uint32(max(existingHome, 0)) // #nosec G115 -- DB check constraint ensures positive uint32 range
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("query existing quota allocation: %w", err)
		}

		// Also respect any proj_id_sys/home still present on the sandboxes table (including soft-deleted sandboxes).
		used := make(map[uint32]struct{})
		rows, qErr := tx.QueryContext(ctx, `SELECT proj_id_sys, proj_id_home FROM quota_allocations`)
		if qErr != nil {
			return fmt.Errorf("list quota_allocations: %w", qErr)
		}
		for rows.Next() {
			var pSys, pHome int64
			if sErr := rows.Scan(&pSys, &pHome); sErr != nil {
				_ = rows.Close()
				return sErr
			}
			if pSys > 0 && pSys <= 0xffffffff {
				used[uint32(pSys)] = struct{}{} // #nosec G115 -- bounded above
			}
			if pHome > 0 && pHome <= 0xffffffff {
				used[uint32(pHome)] = struct{}{} // #nosec G115 -- bounded above
			}
		}
		if rErr := rows.Err(); rErr != nil {
			_ = rows.Close()
			return rErr
		}
		_ = rows.Close()

		sbRows, sbErr := tx.QueryContext(ctx, `SELECT proj_id_sys, proj_id_home FROM sandboxes WHERE proj_id_sys > 0 OR proj_id_home > 0`)
		if sbErr != nil {
			return fmt.Errorf("list sandboxes proj ids: %w", sbErr)
		}
		for sbRows.Next() {
			var pSys, pHome int64
			if sErr := sbRows.Scan(&pSys, &pHome); sErr != nil {
				_ = sbRows.Close()
				return sErr
			}
			if pSys > 0 && pSys <= 0xffffffff {
				used[uint32(pSys)] = struct{}{} // #nosec G115 -- bounded above
			}
			if pHome > 0 && pHome <= 0xffffffff {
				used[uint32(pHome)] = struct{}{} // #nosec G115 -- bounded above
			}
		}
		if rErr := sbRows.Err(); rErr != nil {
			_ = sbRows.Close()
			return rErr
		}
		_ = sbRows.Close()

		base := m.projIDBase
		if base == 0 {
			base = DefaultProjIDBase
		}
		var chosenSys, chosenHome uint32
		for candidate := base; candidate < ^uint32(0)-1; candidate += 2 {
			if _, ok := used[candidate]; ok {
				continue
			}
			if _, ok := used[candidate+1]; ok {
				continue
			}
			chosenSys = candidate
			chosenHome = candidate + 1
			break
		}
		if chosenSys == 0 || chosenHome == 0 {
			return fmt.Errorf("%w: exhausted project id space", ErrQuotaExceeded)
		}

		nowNS := time.Now().UTC().UnixNano()
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO quota_allocations (sandbox_id, proj_id_sys, proj_id_home, last_threshold, allocated_at)
			VALUES (?, ?, ?, 0, ?)`,
			sandboxID, int64(chosenSys), int64(chosenHome), nowNS,
		); err != nil {
			return fmt.Errorf("insert quota allocation: %w", err)
		}
		sysID = chosenSys
		homeID = chosenHome
		return nil
	})
	if err != nil {
		return 0, 0, err
	}
	return sysID, homeID, nil
}

// GetAllocation retrieves persisted quota project IDs and watermark for sandboxID,
// bootstrapping from sandboxes table if created before quota_allocations existed.
func (m *Manager) GetAllocation(ctx context.Context, sandboxID string) (Allocation, error) {
	var (
		alloc       Allocation
		sys, home   int64
		allocatedNS int64
	)
	err := m.db.DB().QueryRowContext(ctx, `
		SELECT sandbox_id, proj_id_sys, proj_id_home, last_threshold, allocated_at
		FROM quota_allocations WHERE sandbox_id = ?`,
		sandboxID,
	).Scan(&alloc.SandboxID, &sys, &home, &alloc.LastThreshold, &allocatedNS)
	if err == nil {
		alloc.ProjIDSys = uint32(max(sys, 0))   // #nosec G115 -- DB positive uint32
		alloc.ProjIDHome = uint32(max(home, 0)) // #nosec G115 -- DB positive uint32
		alloc.AllocatedAt = time.Unix(0, allocatedNS).UTC()
		return alloc, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Allocation{}, fmt.Errorf("query quota allocation: %w", err)
	}

	// Legacy fallback: check sandboxes table and backfill quota_allocations if row exists.
	var sbSys, sbHome int64
	err = m.db.DB().QueryRowContext(ctx, `
		SELECT proj_id_sys, proj_id_home FROM sandboxes WHERE id = ?`,
		sandboxID,
	).Scan(&sbSys, &sbHome)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Allocation{}, fmt.Errorf("%w: %s", ErrNotFound, sandboxID)
		}
		return Allocation{}, err
	}
	if sbSys <= 0 || sbHome <= 0 {
		return Allocation{}, fmt.Errorf("%w: sandbox %s has unallocated project ids", ErrNotFound, sandboxID)
	}
	now := time.Now().UTC()
	_, _ = m.db.DB().ExecContext(ctx, `
		INSERT INTO quota_allocations (sandbox_id, proj_id_sys, proj_id_home, last_threshold, allocated_at)
		VALUES (?, ?, ?, 0, ?) ON CONFLICT(sandbox_id) DO NOTHING`,
		sandboxID, sbSys, sbHome, now.UnixNano(),
	)
	return Allocation{
		SandboxID:   sandboxID,
		ProjIDSys:   uint32(sbSys),  // #nosec G115 -- positive DB value
		ProjIDHome:  uint32(sbHome), // #nosec G115 -- positive DB value
		AllocatedAt: now,
	}, nil
}

// Release clears kernel project quota limits (if configured/native) and frees the DB allocation.
// Intended to be called ONLY on hard purge after sandbox directories have been deleted.
func (m *Manager) Release(ctx context.Context, sandboxID string) error {
	alloc, err := m.GetAllocation(ctx, sandboxID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err == nil && m.backend != nil && m.driverUsesKernelQuota() {
		// Clear limits (0 = unlimited) before recycling the IDs so old caps never leak to future owners.
		_ = m.backend.ClearProjectQuota(m.dataDir, alloc.ProjIDSys)
		_ = m.backend.ClearProjectQuota(m.dataDir, alloc.ProjIDHome)
	}
	if _, delErr := m.db.DB().ExecContext(ctx, `DELETE FROM quota_allocations WHERE sandbox_id = ?`, sandboxID); delErr != nil {
		return fmt.Errorf("delete quota allocation: %w", delErr)
	}
	return nil
}

func (m *Manager) setLastThreshold(ctx context.Context, sandboxID string, threshold int) error {
	_, err := m.db.DB().ExecContext(ctx,
		`UPDATE quota_allocations SET last_threshold = ? WHERE sandbox_id = ?`,
		threshold, sandboxID,
	)
	return err
}
