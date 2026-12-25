package idle

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/stats"
)

func TestEvaluateRulesTable(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	old := now.Add(-10 * time.Minute)
	recent := now.Add(-30 * time.Second)
	baseSB := func() *sandbox.Sandbox {
		return &sandbox.Sandbox{
			ID:             "sbx_idle000000000000000001",
			OwnerID:        "owner-1",
			State:          sandbox.StateRunning,
			LastActivityAt: &old,
			IdlePolicy:     sandbox.IdlePolicy{StopAfterS: 300, EvictAfterS: 600, FreezeAfterS: 120},
		}
	}

	cases := []struct {
		name   string
		sb     func() *sandbox.Sandbox
		sample *stats.Sample
		checks Checks
		want   Action
		reason string
	}{
		{"keep_alive_skips", func() *sandbox.Sandbox { s := baseSB(); s.KeepAlive = true; return s }, nil, Checks{}, ActionNone, "keep_alive"},
		{"job_running_skips", baseSB, nil, Checks{JobRunning: true}, ActionNone, "job_running"},
		{"hook_pending_skips", baseSB, nil, Checks{HookPending: true}, ActionNone, "hook_pending"},
		{"session_active_skips", baseSB, nil, Checks{SessionActive: true}, ActionNone, "session_active"},
		{"restore_running_skips", baseSB, nil, Checks{RestoreOrClone: true}, ActionNone, "restore_or_clone_running"},
		{"cpu_active_skips", baseSB, &stats.Sample{CPUPercent: 10.0}, Checks{}, ActionNone, "cpu_active"},
		{"net_active_skips", baseSB, &stats.Sample{NetRxBPS: 5000}, Checks{}, ActionNone, "net_active"},
		{"recent_activity_not_expired", func() *sandbox.Sandbox { s := baseSB(); s.LastActivityAt = &recent; return s }, nil, Checks{}, ActionNone, "not_expired"},
		{"idle_running_stops", baseSB, &stats.Sample{CPUPercent: 0.5, NetRxBPS: 100}, Checks{}, ActionStop, "stop_after_s"},
		{"idle_stopped_evicts", func() *sandbox.Sandbox { s := baseSB(); s.State = sandbox.StateStopped; return s }, nil, Checks{}, ActionEvict, "evict_after_s"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := Evaluate(tc.sb(), tc.sample, tc.checks, 2.0, 1024.0, now)
			if dec.Action != tc.want || dec.Reason != tc.reason {
				t.Fatalf("got (%v, %q), want (%v, %q)", dec.Action, dec.Reason, tc.want, tc.reason)
			}
		})
	}
}

type fakeDeps struct {
	list      []*sandbox.Sandbox
	ckptErr   error
	freezeCnt atomic.Int32
	ckptCnt   atomic.Int32
	stopCnt   atomic.Int32
	evictCnt  atomic.Int32
}

func (f *fakeDeps) ListSandboxes(_ context.Context) ([]*sandbox.Sandbox, error) { return f.list, nil }
func (f *fakeDeps) ActivityChecks(_ context.Context, _ string) Checks           { return Checks{} }
func (f *fakeDeps) FreezeSandbox(_ context.Context, _ string) error {
	f.freezeCnt.Add(1)
	return nil
}
func (f *fakeDeps) FinalCheckpoint(_ context.Context, _ string) error {
	f.ckptCnt.Add(1)
	return f.ckptErr
}
func (f *fakeDeps) StopSandbox(_ context.Context, _ string) error {
	f.stopCnt.Add(1)
	return nil
}
func (f *fakeDeps) EvictSandbox(_ context.Context, _ string) error {
	f.evictCnt.Add(1)
	return nil
}

func TestStoreDownStillStopsAndBlocksEviction(t *testing.T) {
	now := time.Now().UTC()
	old := now.Add(-1 * time.Hour)
	sb := &sandbox.Sandbox{
		ID:             "sbx_idle000000000000000002",
		OwnerID:        "owner-1",
		State:          sandbox.StateRunning,
		LastActivityAt: &old,
		IdlePolicy:     sandbox.IdlePolicy{StopAfterS: 60, EvictAfterS: 120},
	}
	deps := &fakeDeps{list: []*sandbox.Sandbox{sb}, ckptErr: errors.New("blobstore unreachable")}
	bus := events.NewBus(nil, 64)
	det := NewDetector(Options{
		Deps:                   deps,
		Bus:                    bus,
		MaxParallelCheckpoints: 1,
		Now:                    func() time.Time { return now },
	})

	det.SweepOnce(context.Background())
	if deps.ckptCnt.Load() != 1 || deps.stopCnt.Load() != 1 {
		t.Fatalf("expected checkpoint attempt + stop even when store down: ckpt=%d stop=%d", deps.ckptCnt.Load(), deps.stopCnt.Load())
	}
	if _, blocked := det.IsEvictionBlocked(sb.ID); !blocked {
		t.Fatal("expected eviction blocked after failed final checkpoint")
	}

	// Next sweep in stopped state must skip eviction.
	sb.State = sandbox.StateStopped
	det.SweepOnce(context.Background())
	if deps.evictCnt.Load() != 0 {
		t.Fatalf("expected eviction skipped while blocked, got %d", deps.evictCnt.Load())
	}

	// Verify clean Start/Close without goroutine leak.
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	det.Start(ctx)
	cancel()
	det.Close()
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", before, after)
	}
}
