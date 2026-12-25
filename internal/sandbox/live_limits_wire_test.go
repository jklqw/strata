package sandbox_test

import (
	"context"
	"errors"
	"testing"

	"github.com/jklqw/strata/internal/sandbox"
)

type fakeCapError struct{}

func (fakeCapError) Error() string { return "capacity exceeded for memory_mb" }
func (fakeCapError) CapacityDetails() (string, any) {
	return "capacity_exceeded", map[string]string{"resource": "memory_mb"}
}

func TestUpdateUsesLiveLimitsApplierAuditAndRollback(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mgr, st, _, _ := setupSandboxTestEnv(t)

	sb, err := mgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_live_wire",
		Name:     "wire-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateStopped, sandbox.StateStarting); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.TransitionState(ctx, sb.ID, sandbox.StateStarting, sandbox.StateRunning); err != nil {
		t.Fatal(err)
	}

	var calls int
	var gotPrev, gotNext sandbox.Limits
	var retErr error
	mgr.SetLiveLimitsApplier(func(_ context.Context, _ *sandbox.Sandbox, prev, next sandbox.Limits) error {
		calls++
		gotPrev = prev
		gotNext = next
		return retErr
	})

	next := sandbox.Limits{MemoryMB: 2048, CPUMillis: 1000, CPUBurstMillis: 1500, PIDs: 256, DiskMB: 2048}
	if _, err := mgr.Update(ctx, sb.ID, sandbox.UpdateRequest{Limits: &next}); err != nil {
		t.Fatalf("Update running failed: %v", err)
	}
	if calls != 1 || gotPrev.MemoryMB != sb.Limits.MemoryMB || gotNext.MemoryMB != 2048 {
		t.Fatalf("unexpected live limits call: calls=%d prev=%+v next=%+v", calls, gotPrev, gotNext)
	}

	var auditCount int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE sandbox_id = ? AND action = 'sandbox.limits_updated'`, sb.ID).Scan(&auditCount); err != nil {
		t.Fatal(err)
	}
	if auditCount != 1 {
		t.Fatalf("expected 1 sandbox.limits_updated audit row, got %d", auditCount)
	}

	// Failure must preserve CapacityDetails and roll back DB limits.
	retErr = fakeCapError{}
	tooBig := sandbox.Limits{MemoryMB: 4096, CPUMillis: 1000, CPUBurstMillis: 1500, PIDs: 256, DiskMB: 2048}
	_, err = mgr.Update(ctx, sb.ID, sandbox.UpdateRequest{Limits: &tooBig})
	if err == nil {
		t.Fatal("expected error when liveLimitsApplier fails")
	}
	var capErr interface{ CapacityDetails() (string, any) }
	if !errors.As(err, &capErr) {
		t.Fatalf("expected CapacityDetails unwrap on error, got %v", err)
	}
	after, err := mgr.Get(ctx, sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Limits.MemoryMB != 2048 {
		t.Fatalf("expected DB limits rolled back to 2048, got %d", after.Limits.MemoryMB)
	}
}
