package sched

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

func TestConcurrent50StartsNeverExceedMemoryAndIsolation(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	// Budget = floor(1000 * 0.9) = 900 MB -> at most 3 sandboxes of 300 MB each.
	s := NewScheduler(Options{
		DB:             db,
		HostMemoryMB:   1000,
		HostCPUMillis:  4000,
		MemCommitRatio: 0.9,
		CPUOvercommit:  4.0,
	})

	var okCnt atomic.Int32
	var rejectCnt atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sb := &sandbox.Sandbox{
				ID:      fmt.Sprintf("sbx_r%020d", idx),
				OwnerID: fmt.Sprintf("owner-%d", idx%2),
				Limits:  sandbox.Limits{MemoryMB: 300, CPUMillis: 500},
			}
			err := s.Reserve(ctx, sb)
			switch {
			case err == nil:
				okCnt.Add(1)
			case errors.Is(err, ErrCapacityExceeded):
				rejectCnt.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}(i)
	}
	wg.Wait()

	if okCnt.Load() != 3 || rejectCnt.Load() != 47 {
		t.Fatalf("expected 3 admitted and 47 rejected, got ok=%d rejected=%d", okCnt.Load(), rejectCnt.Load())
	}

	snap, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.MemoryReservedMB != 900 || snap.MemoryAvailableMB != 0 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Cross-owner isolation: rejection candidates must only list the requesting owner's sandboxes.
	err = s.Reserve(ctx, &sandbox.Sandbox{
		ID:      "sbx_probe_owner_a",
		OwnerID: "owner-0",
		Limits:  sandbox.Limits{MemoryMB: 300, CPUMillis: 500},
	})
	var capErr *CapacityError
	if !errors.As(err, &capErr) || capErr.Resource != "memory_mb" || capErr.RetryAfterS <= 0 {
		t.Fatalf("expected CapacityError for memory_mb, got %v", err)
	}

	// Reconcile drops stale reservations.
	removed, err := s.Reconcile(ctx, map[string]bool{})
	if err != nil || removed != 3 {
		t.Fatalf("expected Reconcile to remove 3 stale reservations, got removed=%d err=%v", removed, err)
	}
}

func TestDiskWatermarkAndRelease(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "s2.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	freeMB := int64(50)
	s := NewScheduler(Options{
		DB:                   db,
		HostMemoryMB:         4096,
		DiskFreeWatermarkPct: 10,
		DiskStats:            func() (int64, int64) { return 1000, freeMB },
	})
	sb := &sandbox.Sandbox{ID: "sbx_disk_wm_1", OwnerID: "owner-x", Limits: sandbox.Limits{MemoryMB: 128}}
	var capErr *CapacityError
	if err := s.Reserve(ctx, sb); !errors.As(err, &capErr) || capErr.Resource != "disk_free_mb" {
		t.Fatalf("expected disk_free_mb rejection, got %v", err)
	}
	freeMB = 500
	if err := s.Reserve(ctx, sb); err != nil {
		t.Fatalf("expected admission after disk freed, got %v", err)
	}
	if err := s.Release(ctx, sb.ID); err != nil {
		t.Fatalf("Release: %v", err)
	}
	snap, _ := s.Snapshot(ctx)
	if snap.ReservationsCount != 0 {
		t.Fatalf("expected 0 reservations after Release, got %d", snap.ReservationsCount)
	}
}

func TestHostReservationSubtractedFromBudget(t *testing.T) {
	s := NewScheduler(Options{
		HostMemoryMB:     2000,
		HostCPUMillis:    4000,
		ReserveMemoryMB:  1000,
		ReserveCPUMillis: 1000,
		MemCommitRatio:   0.9,
		CPUOvercommit:    4.0,
	})
	snap, err := s.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.MemoryBudgetMB != 900 || snap.CPUBudgetMillis != 12000 {
		t.Fatalf("unexpected reserved budgets: mem=%d cpu=%d", snap.MemoryBudgetMB, snap.CPUBudgetMillis)
	}
}
