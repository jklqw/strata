package sched

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

func TestSchedulerReserveDiskMB(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	sc := NewScheduler(Options{
		DB:                   st,
		HostMemoryMB:         8192,
		HostCPUMillis:        4000,
		ReserveDiskMB:        2048,
		DiskFreeWatermarkPct: 10,
		DiskStats:            func() (int64, int64) { return 10000, 2500 }, // minFree = 1000 + 2048 = 3048 > 2500
	})

	sb := &sandbox.Sandbox{
		ID:      "sbx_disk_reserve_1",
		OwnerID: "u_disk",
		Limits:  sandbox.Limits{MemoryMB: 256, CPUMillis: 250},
	}
	err = sc.Reserve(ctx, sb)
	if !errors.Is(err, ErrCapacityExceeded) {
		t.Fatalf("expected ErrCapacityExceeded due to reserve_disk_mb, got %v", err)
	}
	var ce *CapacityError
	if !errors.As(err, &ce) || ce.Resource != "disk_free_mb" {
		t.Fatalf("expected disk_free_mb CapacityError, got %+v", err)
	}

	snap, err := sc.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.ReserveDiskMB != 2048 || snap.DiskBudgetMB != 7952 {
		t.Fatalf("unexpected disk reserve snapshot: reserve=%d budget=%d", snap.ReserveDiskMB, snap.DiskBudgetMB)
	}
}
