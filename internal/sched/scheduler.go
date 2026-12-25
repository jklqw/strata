package sched

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

// ErrCapacityExceeded is returned (wrapped in *CapacityError) when admission control denies a start/hydrate/clone.
var ErrCapacityExceeded = errors.New("capacity_exceeded")

// CapacityError carries the machine-readable 409 capacity_exceeded payload (§11.5).
type CapacityError struct {
	Resource    string   `json:"resource"`
	Requested   int64    `json:"requested"`
	Available   int64    `json:"available"`
	RetryAfterS int      `json:"retry_after"`
	Candidates  []string `json:"candidates,omitempty"`
}

func (e *CapacityError) Error() string {
	return fmt.Sprintf("capacity exceeded for %s: requested=%d available=%d", e.Resource, e.Requested, e.Available)
}

// Unwrap satisfies errors.Is(err, ErrCapacityExceeded).
func (e *CapacityError) Unwrap() error { return ErrCapacityExceeded }

// CapacityDetails exposes the machine-readable error code and payload without import cycles.
func (e *CapacityError) CapacityDetails() (string, any) {
	return "capacity_exceeded", e
}

// HostCapacity reports current host capacity, allocations, reservations, and state counts.
type HostCapacity struct {
	HostMemoryMB         int64    `json:"host_memory_mb"`
	MemoryCommitRatio    float64  `json:"memory_commit_ratio"`
	MemoryBudgetMB       int64    `json:"memory_budget_mb"`
	MemoryReservedMB     int64    `json:"memory_reserved_mb"`
	MemoryAvailableMB    int64    `json:"memory_available_mb"`
	HostCPUMillis        int64    `json:"host_cpu_millis"`
	CPUOvercommit        float64  `json:"cpu_overcommit"`
	CPUBudgetMillis      int64    `json:"cpu_budget_millis"`
	CPUReservedMillis    int64    `json:"cpu_reserved_millis"`
	CPUAvailableMillis   int64    `json:"cpu_available_millis"`
	DiskTotalMB          int64    `json:"disk_total_mb"`
	DiskFreeMB           int64    `json:"disk_free_mb"`
	ReserveDiskMB        int64    `json:"reserve_disk_mb"`
	DiskBudgetMB         int64    `json:"disk_budget_mb"`
	DiskFreeWatermarkPct int      `json:"disk_free_watermark_pct"`
	MaxSandboxes         int      `json:"max_sandboxes"`
	MaxRunning           int      `json:"max_running"`
	TotalSandboxes       int      `json:"total_sandboxes"`
	RunningCount         int      `json:"running_count"`
	StoppedCount         int      `json:"stopped_count"`
	ColdCount            int      `json:"cold_count"`
	ReservationsCount    int      `json:"reservations_count"`
	Warnings             []string `json:"warnings,omitempty"`
}

// Options configures a Scheduler.
type Options struct {
	DB                   *store.Store
	HostMemoryMB         int64
	HostCPUMillis        int64
	ReserveMemoryMB      int64
	ReserveCPUMillis     int64
	ReserveDiskMB        int64
	MemCommitRatio       float64
	CPUOvercommit        float64
	DiskFreeWatermarkPct int
	MaxSandboxes         int
	MaxRunning           int
	DiskStats            func() (totalMB, freeMB int64)
}

// Scheduler performs atomic SQLite-backed admission control and reservation tracking.
type Scheduler struct {
	db                   *store.Store
	hostMemMB            int64
	hostCPUMillis        int64
	reserveMemMB         int64
	reserveCPUMillis     int64
	reserveDiskMB        int64
	memCommitRatio       float64
	cpuOvercommit        float64
	diskFreeWatermarkPct int
	maxSandboxes         int
	maxRunning           int
	diskStats            func() (int64, int64)
}

// NewScheduler constructs a Scheduler with safe defaults.
func NewScheduler(opts Options) *Scheduler {
	memRatio := opts.MemCommitRatio
	if memRatio <= 0 || memRatio > 1.0 {
		memRatio = 0.9
	}
	cpuOver := opts.CPUOvercommit
	if cpuOver <= 0 {
		cpuOver = 4.0
	}
	diskWM := opts.DiskFreeWatermarkPct
	if diskWM < 0 || diskWM >= 100 {
		diskWM = 10
	}
	return &Scheduler{
		db:                   opts.DB,
		hostMemMB:            opts.HostMemoryMB,
		hostCPUMillis:        opts.HostCPUMillis,
		reserveMemMB:         max(0, opts.ReserveMemoryMB),
		reserveCPUMillis:     max(0, opts.ReserveCPUMillis),
		reserveDiskMB:        max(0, opts.ReserveDiskMB),
		memCommitRatio:       memRatio,
		cpuOvercommit:        cpuOver,
		diskFreeWatermarkPct: diskWM,
		maxSandboxes:         opts.MaxSandboxes,
		maxRunning:           opts.MaxRunning,
		diskStats:            opts.DiskStats,
	}
}

func (s *Scheduler) budgets() (memBudget, cpuBudget int64) {
	usableMem := max(0, s.hostMemMB-s.reserveMemMB)
	usableCPU := max(0, s.hostCPUMillis-s.reserveCPUMillis)
	return int64(math.Floor(float64(usableMem) * s.memCommitRatio)),
		int64(math.Floor(float64(usableCPU) * s.cpuOvercommit))
}

// Reserve atomically checks host capacity inside a SQLite transaction and records a reservation.
// Concurrent callers serialize cleanly via store.Store.Tx (SetMaxOpenConns(1)).
func (s *Scheduler) Reserve(ctx context.Context, sb *sandbox.Sandbox) error {
	if s.db == nil || sb == nil {
		return nil
	}
	memBudget, cpuBudget := s.budgets()

	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		// Idempotent: if already reserved for this sandbox, update only if delta fits.
		var existingMem, existingCPU int64
		var already bool
		if err := tx.QueryRowContext(ctx,
			`SELECT memory_mb, cpu_millis FROM sched_reservations WHERE sandbox_id = ?`, sb.ID,
		).Scan(&existingMem, &existingCPU); err == nil {
			already = true
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}

		var usedMem, usedCPU int64
		var resCount int
		if err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(SUM(memory_mb), 0), COALESCE(SUM(cpu_millis), 0), COUNT(*) FROM sched_reservations`,
		).Scan(&usedMem, &usedCPU, &resCount); err != nil {
			return err
		}
		if already {
			usedMem -= existingMem
			usedCPU -= existingCPU
			resCount--
		}

		candidates := sameOwnerCandidates(ctx, tx, sb.OwnerID, sb.ID)

		if s.maxRunning > 0 && resCount+1 > s.maxRunning {
			return &CapacityError{
				Resource:    "max_running",
				Requested:   1,
				Available:   int64(max(0, s.maxRunning-resCount)),
				RetryAfterS: 30,
				Candidates:  candidates,
			}
		}
		if s.hostMemMB > 0 && usedMem+sb.Limits.MemoryMB > memBudget {
			return &CapacityError{
				Resource:    "memory_mb",
				Requested:   sb.Limits.MemoryMB,
				Available:   max(0, memBudget-usedMem),
				RetryAfterS: 30,
				Candidates:  candidates,
			}
		}
		if s.hostCPUMillis > 0 && usedCPU+sb.Limits.CPUMillis > cpuBudget {
			return &CapacityError{
				Resource:    "cpu_millis",
				Requested:   sb.Limits.CPUMillis,
				Available:   max(0, cpuBudget-usedCPU),
				RetryAfterS: 30,
				Candidates:  candidates,
			}
		}
		if s.diskStats != nil && (s.diskFreeWatermarkPct > 0 || s.reserveDiskMB > 0) {
			totalMB, freeMB := s.diskStats()
			if totalMB > 0 {
				minFreeMB := (totalMB*int64(s.diskFreeWatermarkPct))/100 + s.reserveDiskMB
				if freeMB < minFreeMB {
					return &CapacityError{
						Resource:    "disk_free_mb",
						Requested:   minFreeMB,
						Available:   freeMB,
						RetryAfterS: 60,
						Candidates:  candidates,
					}
				}
			}
		}

		now := time.Now().UTC().Format(time.RFC3339Nano)
		_, err := tx.ExecContext(ctx,
			`INSERT INTO sched_reservations (sandbox_id, owner_id, memory_mb, cpu_millis, created_at)
			 VALUES (?, ?, ?, ?, ?)
			 ON CONFLICT(sandbox_id) DO UPDATE SET owner_id=excluded.owner_id, memory_mb=excluded.memory_mb, cpu_millis=excluded.cpu_millis`,
			sb.ID, sb.OwnerID, sb.Limits.MemoryMB, sb.Limits.CPUMillis, now,
		)
		return err
	})
}

func sameOwnerCandidates(ctx context.Context, tx *sql.Tx, ownerID, excludeID string) []string {
	rows, err := tx.QueryContext(ctx,
		`SELECT sandbox_id FROM sched_reservations WHERE owner_id = ? AND sandbox_id != ? ORDER BY created_at ASC LIMIT 10`,
		ownerID, excludeID,
	)
	if err != nil {
		return nil
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out
}

// Release removes a sandbox's reservation on stop, crash, failure, or purge.
func (s *Scheduler) Release(ctx context.Context, sandboxID string) error {
	if s.db == nil {
		return nil
	}
	_, err := s.db.DB().ExecContext(ctx, `DELETE FROM sched_reservations WHERE sandbox_id = ?`, sandboxID)
	return err
}

// Reconcile drops any reservation whose sandbox is not in activeIDs (crash recovery after kill -9).
func (s *Scheduler) Reconcile(ctx context.Context, activeIDs map[string]bool) (int, error) {
	if s.db == nil {
		return 0, nil
	}
	rows, err := s.db.DB().QueryContext(ctx, `SELECT sandbox_id FROM sched_reservations`)
	if err != nil {
		return 0, err
	}
	var stale []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && !activeIDs[id] {
			stale = append(stale, id)
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	removed := 0
	for _, id := range stale {
		if _, err := s.db.DB().ExecContext(ctx, `DELETE FROM sched_reservations WHERE sandbox_id = ?`, id); err == nil {
			removed++
		}
	}
	return removed, nil
}

// Snapshot computes current host capacity, reservations, sandbox counts, and warnings.
func (s *Scheduler) Snapshot(ctx context.Context) (HostCapacity, error) {
	memBudget, cpuBudget := s.budgets()
	snap := HostCapacity{
		HostMemoryMB:         s.hostMemMB,
		MemoryCommitRatio:    s.memCommitRatio,
		MemoryBudgetMB:       memBudget,
		HostCPUMillis:        s.hostCPUMillis,
		CPUOvercommit:        s.cpuOvercommit,
		CPUBudgetMillis:      cpuBudget,
		DiskFreeWatermarkPct: s.diskFreeWatermarkPct,
		MaxSandboxes:         s.maxSandboxes,
		MaxRunning:           s.maxRunning,
	}
	if s.diskStats != nil {
		snap.DiskTotalMB, snap.DiskFreeMB = s.diskStats()
		snap.ReserveDiskMB = s.reserveDiskMB
		snap.DiskBudgetMB = max(0, snap.DiskTotalMB-s.reserveDiskMB)
		if snap.DiskTotalMB > 0 {
			minFree := (snap.DiskTotalMB*int64(s.diskFreeWatermarkPct))/100 + s.reserveDiskMB
			if snap.DiskFreeMB < minFree {
				snap.Warnings = append(snap.Warnings, "disk free space below watermark")
			}
		}
	}
	if s.db == nil {
		return snap, nil
	}

	if err := s.db.DB().QueryRowContext(ctx,
		`SELECT COALESCE(SUM(memory_mb), 0), COALESCE(SUM(cpu_millis), 0), COUNT(*) FROM sched_reservations`,
	).Scan(&snap.MemoryReservedMB, &snap.CPUReservedMillis, &snap.ReservationsCount); err != nil {
		return snap, err
	}
	snap.MemoryAvailableMB = max(0, snap.MemoryBudgetMB-snap.MemoryReservedMB)
	snap.CPUAvailableMillis = max(0, snap.CPUBudgetMillis-snap.CPUReservedMillis)

	rows, err := s.db.DB().QueryContext(ctx,
		`SELECT state, COUNT(*) FROM sandboxes WHERE deleted_at IS NULL GROUP BY state`,
	)
	if err == nil {
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var st string
			var cnt int
			if rows.Scan(&st, &cnt) == nil {
				snap.TotalSandboxes += cnt
				switch sandbox.State(st) {
				case sandbox.StateRunning, sandbox.StatePaused:
					snap.RunningCount += cnt
				case sandbox.StateStopped:
					snap.StoppedCount += cnt
				case sandbox.StateCold:
					snap.ColdCount += cnt
				}
			}
		}
	}
	if snap.MemoryBudgetMB > 0 && snap.MemoryAvailableMB < snap.MemoryBudgetMB/10 {
		snap.Warnings = append(snap.Warnings, "memory available below 10% of budget")
	}
	return snap, nil
}
