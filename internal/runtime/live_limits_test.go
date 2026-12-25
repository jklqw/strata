package runtime

import (
	"context"
	"errors"
	"testing"

	"github.com/jklqw/strata/internal/sandbox"
)

type stubLiveSched struct {
	reserveErr error
	calls      []int64
}

func (s *stubLiveSched) Reserve(_ context.Context, sb *sandbox.Sandbox) error {
	s.calls = append(s.calls, sb.Limits.MemoryMB)
	return s.reserveErr
}
func (s *stubLiveSched) Release(_ context.Context, _ string) error { return nil }
func (s *stubLiveSched) Reconcile(_ context.Context, _ map[string]bool) (int, error) {
	return 0, nil
}

type stubLiveQuota struct {
	err   error
	calls []int64
}

func (q *stubLiveQuota) EnsureSandbox(_ context.Context, sb *sandbox.Sandbox) error {
	q.calls = append(q.calls, sb.Limits.DiskMB)
	return q.err
}

func TestApplyLiveLimitsRollbackOnFailure(t *testing.T) {
	prev := sandbox.Limits{MemoryMB: 512, CPUMillis: 500, PIDs: 256, DiskMB: 1024}
	next := sandbox.Limits{MemoryMB: 1024, CPUMillis: 1000, PIDs: 512, DiskMB: 2048}
	sb := &sandbox.Sandbox{ID: "sbx_live01", OwnerID: "owner-1", State: sandbox.StateRunning, Limits: prev}

	// Scheduler rejection stops before touching kernel/quota.
	scFail := &stubLiveSched{reserveErr: errors.New("capacity_exceeded")}
	q := &stubLiveQuota{}
	c := &Controller{scheduler: scFail, quota: q}
	if err := c.ApplyLiveLimits(context.Background(), sb, prev, next); err == nil {
		t.Fatal("expected scheduler rejection error")
	}
	if len(q.calls) != 0 {
		t.Fatalf("quota should not be called after scheduler rejection, got %v", q.calls)
	}

	// Quota failure rolls back scheduler reservation to prev.
	scOK := &stubLiveSched{}
	qFail := &stubLiveQuota{err: errors.New("shrink below usage")}
	c2 := &Controller{scheduler: scOK, quota: qFail}
	if err := c2.ApplyLiveLimits(context.Background(), sb, prev, next); err == nil {
		t.Fatal("expected quota failure error")
	}
	if len(scOK.calls) != 2 || scOK.calls[0] != 1024 || scOK.calls[1] != 512 {
		t.Fatalf("expected reserve(1024) then rollback reserve(512), got %v", scOK.calls)
	}
}
