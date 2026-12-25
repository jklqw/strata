package cgroup

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/store"
)

func TestOOMHistoryStoreBoundedAndRestartTracker(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "oom.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	hs := NewOOMHistoryStore(db, 3)
	sbID := "sbx_oom0000000000000000001"
	for i := 1; i <= 5; i++ {
		if err := hs.Record(ctx, OOMDiagnostic{
			SandboxID:     sbID,
			OwnerID:       "owner-1",
			OOMCount:      int64(i),
			OOMKillCount:  int64(i),
			MemPeakBytes:  int64(i) * 1024,
			MemLimitBytes: 4096,
			ScopeKilled:   true,
			MemoryStat:    map[string]int64{"anon": 2048},
			ActionTaken:   OOMPolicyNone,
		}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	got, err := hs.List(ctx, sbID, 10)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(got) != 3 || got[0].OOMCount != 5 || got[2].OOMCount != 3 {
		t.Fatalf("expected newest 3 OOM events [5,4,3], got %+v", got)
	}
	if !got[0].ScopeKilled || got[0].MemoryStat["anon"] != 2048 {
		t.Fatalf("unexpected diagnostic fields: %+v", got[0])
	}

	// Restart policy: none refuses immediately; restart respects bounded cap & exponential backoff.
	tr := NewOOMRestartTracker(2, 5*time.Second, time.Now)
	if ok, _, reason := tr.Decide(sbID, OOMPolicyNone); ok || reason != "policy_none" {
		t.Fatalf("expected policy_none refusal, got ok=%v reason=%q", ok, reason)
	}
	ok1, b1, _ := tr.Decide(sbID, OOMPolicyRestart)
	ok2, b2, _ := tr.Decide(sbID, OOMPolicyRestart)
	ok3, _, r3 := tr.Decide(sbID, OOMPolicyRestart)
	if !ok1 || b1 != 5*time.Second || !ok2 || b2 != 10*time.Second || ok3 || r3 != "retry_cap_reached" {
		t.Fatalf("unexpected retry sequence: (%v,%v) (%v,%v) (%v,%q)", ok1, b1, ok2, b2, ok3, r3)
	}
	tr.Reset(sbID)
	if ok, _, _ := tr.Decide(sbID, OOMPolicyRestart); !ok {
		t.Fatal("expected restart allowed again after Reset")
	}
}
