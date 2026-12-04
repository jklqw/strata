package quota

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

func TestComputeRebalanceElasticAndClamping(t *testing.T) {
	const mib = 1024 * 1024
	budget := uint64(100 * mib)
	inoBudget := uint64(25600)

	// Empty trees: both sides get 100% of combined budget so single-tree burst succeeds without false ENOSPC.
	p0 := ComputeRebalance(budget, inoBudget, 0, 0, 1, 1)
	if p0.OverBudget {
		t.Fatal("expected OverBudget=false when empty")
	}
	if p0.SysBlkHardBB != budget/BBSize || p0.HomeBlkHardBB != budget/BBSize {
		t.Fatalf("expected full budget on empty trees: sys=%d home=%d want=%d", p0.SysBlkHardBB, p0.HomeBlkHardBB, budget/BBSize)
	}

	// Single-tree fill (home = 85 MiB, sys = 2 MiB): sys shrinks to 15 MiB; home keeps 98 MiB headroom.
	p1 := ComputeRebalance(budget, inoBudget, 2*mib, 85*mib, 10, 100)
	if p1.OverBudget {
		t.Fatal("expected OverBudget=false at 87 MiB")
	}
	if got := p1.SysBlkHardBB * BBSize; got != 15*mib {
		t.Fatalf("sys hard limit = %d, want %d", got, 15*mib)
	}
	if got := p1.HomeBlkHardBB * BBSize; got != 98*mib {
		t.Fatalf("home hard limit = %d, want %d", got, 98*mib)
	}

	// Combined overrun (dual-writer transient overshoot: sys = 60 MiB, home = 50 MiB > 100 MiB):
	// both must clamp strictly to their current usage (no zero/unlimited!).
	pOver := ComputeRebalance(budget, inoBudget, 60*mib, 50*mib, 500, 400)
	if !pOver.OverBudget {
		t.Fatal("expected OverBudget=true at 110 MiB")
	}
	if got := pOver.SysBlkHardBB * BBSize; got != 60*mib {
		t.Fatalf("overrun sys hard = %d, want %d", got, 60*mib)
	}
	if got := pOver.HomeBlkHardBB * BBSize; got != 50*mib {
		t.Fatalf("overrun home hard = %d, want %d", got, 50*mib)
	}

	// Extreme corner: sys = 0 bytes, home = 100 MiB. sys hard limit must be 1 BB (512B), NEVER 0 (which XFS treats as unlimited!).
	pZero := ComputeRebalance(budget, inoBudget, 0, 100*mib, 1, 200)
	if !pZero.OverBudget {
		t.Fatal("expected OverBudget=true at exact budget")
	}
	if pZero.SysBlkHardBB != 1 {
		t.Fatalf("expected SysBlkHardBB=1 (non-zero lock), got %d", pZero.SysBlkHardBB)
	}

	// Inode exhaustion must also clamp both inode limits even if byte usage is small.
	pIno := ComputeRebalance(budget, inoBudget, 4*mib, 4*mib, 20000, 6000)
	if !pIno.OverBudget {
		t.Fatal("expected OverBudget=true on inode exhaustion")
	}
	if pIno.SysInoHard != 20000 || pIno.HomeInoHard != 6000 {
		t.Fatalf("expected inode clamp (20000, 6000), got (%d, %d)", pIno.SysInoHard, pIno.HomeInoHard)
	}
}

func TestThresholdBuckets(t *testing.T) {
	cases := []struct {
		used, limit uint64
		wantBucket  int
	}{
		{0, 1000, 0},
		{799, 1000, 0},
		{800, 1000, 80},
		{949, 1000, 80},
		{950, 1000, 95},
		{999, 1000, 95},
		{1000, 1000, 100},
		{1500, 1000, 100},
	}
	for _, tc := range cases {
		_, got := ThresholdForUsage(tc.used, tc.limit)
		if got != tc.wantBucket {
			t.Fatalf("ThresholdForUsage(%d, %d) bucket = %d, want %d", tc.used, tc.limit, got, tc.wantBucket)
		}
	}
}

type fakeBackend struct {
	mu      sync.Mutex
	labeled map[string]uint32
	usage   map[uint32]ProjectQuotaState
	limits  map[uint32]ProjectQuotaState
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		labeled: make(map[string]uint32),
		usage:   make(map[uint32]ProjectQuotaState),
		limits:  make(map[uint32]ProjectQuotaState),
	}
}

func (f *fakeBackend) SetProjectIDRecursive(_ string, relPath string, projID uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labeled[relPath] = projID
	return nil
}

func (f *fakeBackend) GetProjectQuota(_ string, projID uint32) (ProjectQuotaState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := f.usage[projID]
	l := f.limits[projID]
	u.BlkSoftBytes = l.BlkSoftBytes
	u.BlkHardBytes = l.BlkHardBytes
	u.InoSoft = l.InoSoft
	u.InoHard = l.InoHard
	u.Active = true
	return u, nil
}

func (f *fakeBackend) SetProjectQuota(_ string, projID uint32, blkSoftBB, blkHardBB, inoSoft, inoHard uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.limits[projID] = ProjectQuotaState{
		BlkSoftBytes: blkSoftBB * BBSize,
		BlkHardBytes: blkHardBB * BBSize,
		InoSoft:      inoSoft,
		InoHard:      inoHard,
		Active:       true,
	}
	return nil
}

func (f *fakeBackend) ClearProjectQuota(_ string, projID uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.limits, projID)
	delete(f.usage, projID)
	return nil
}

func (f *fakeBackend) setBytes(projID uint32, b uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.usage[projID]
	s.BytesUsed = b
	s.InodesUsed = max(uint64(1), b/4096)
	f.usage[projID] = s
}

type fakeSandboxLookup struct {
	mu  sync.Mutex
	sbs map[string]*sandbox.Sandbox
}

func (l *fakeSandboxLookup) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	sb, ok := l.sbs[id]
	if !ok {
		return nil, sandbox.ErrNotFound
	}
	cp := *sb
	return &cp, nil
}

func (l *fakeSandboxLookup) List(_ context.Context, _ sandbox.ListFilter) ([]*sandbox.Sandbox, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*sandbox.Sandbox, 0, len(l.sbs))
	for _, sb := range l.sbs {
		cp := *sb
		out = append(out, &cp)
	}
	return out, nil
}

func TestAllocatorPersistenceAndThresholdEvents(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	bus := events.NewBus(st, 100)
	subCh, cancel := bus.Subscribe(events.Filter{TypePrefix: "quota."})
	defer cancel()

	fb := newFakeBackend()
	lookup := &fakeSandboxLookup{sbs: make(map[string]*sandbox.Sandbox)}
	mgr, err := NewManager(Options{
		Mode:         ModeXFSPrjQuota,
		DataDir:      tmp,
		SandboxesDir: filepath.Join(tmp, "sandboxes"),
		ProjIDBase:   10000,
		DB:           st,
		Bus:          bus,
		Sandboxes:    lookup,
		Backend:      fb,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Idempotent allocate for sbx_a, distinct pair for sbx_b.
	sysA, homeA, err := mgr.Allocate(ctx, "sbx_a")
	if err != nil {
		t.Fatal(err)
	}
	sysA2, homeA2, err := mgr.Allocate(ctx, "sbx_a")
	if err != nil || sysA2 != sysA || homeA2 != homeA {
		t.Fatalf("Allocate not idempotent: (%d,%d) vs (%d,%d), err=%v", sysA, homeA, sysA2, homeA2, err)
	}
	sysB, homeB, err := mgr.Allocate(ctx, "sbx_b")
	if err != nil {
		t.Fatal(err)
	}
	if sysB == sysA || sysB == homeA || homeB == sysA || homeB == homeA || sysB == homeB {
		t.Fatalf("overlapping proj ids: a=(%d,%d) b=(%d,%d)", sysA, homeA, sysB, homeB)
	}

	sbA := &sandbox.Sandbox{
		ID:         "sbx_a",
		OwnerID:    "u_test",
		ProjIDSys:  sysA,
		ProjIDHome: homeA,
		Limits:     sandbox.Limits{DiskMB: 100},
		State:      sandbox.StateRunning,
	}
	lookup.sbs[sbA.ID] = sbA

	if err := mgr.EnsureSandbox(ctx, sbA); err != nil {
		t.Fatal(err)
	}
	if fb.labeled[filepath.Join("sbx_a", "upper")] != sysA || fb.labeled[filepath.Join("sbx_a", "work")] != sysA {
		t.Fatalf("upper and work MUST share sysA=%d: %+v", sysA, fb.labeled)
	}
	if fb.labeled[filepath.Join("sbx_a", "home")] != homeA {
		t.Fatalf("home must have homeA=%d: %+v", homeA, fb.labeled)
	}

	const mib = 1024 * 1024
	// Jump usage straight to 96 MiB (home=86 MiB, sys=10 MiB) -> should emit 80 AND 95 thresholds, not duplicate on repeat.
	fb.setBytes(homeA, 86*mib)
	fb.setBytes(sysA, 10*mib)
	if _, err := mgr.RebalanceSandbox(ctx, "sbx_a"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RebalanceSandbox(ctx, "sbx_a"); err != nil {
		t.Fatal(err)
	}

	var got []int
	deadline := time.After(2 * time.Second)
	for len(got) < 2 {
		select {
		case ev := <-subCh:
			var p struct {
				ThresholdPct int `json:"threshold_pct"`
			}
			_ = json.Unmarshal(ev.Payload, &p)
			got = append(got, p.ThresholdPct)
		case <-deadline:
			t.Fatalf("timed out waiting for 80 & 95 events, got %v", got)
		}
	}
	if got[0] != 80 || got[1] != 95 {
		t.Fatalf("expected [80 95] events, got %v", got)
	}

	// Reach 100 MiB -> emits 100 event.
	fb.setBytes(homeA, 90*mib)
	if _, err := mgr.RebalanceSandbox(ctx, "sbx_a"); err != nil {
		t.Fatal(err)
	}
	ev100 := <-subCh
	var p100 struct {
		ThresholdPct int `json:"threshold_pct"`
	}
	_ = json.Unmarshal(ev100.Payload, &p100)
	if p100.ThresholdPct != 100 {
		t.Fatalf("expected 100%% event, got %d", p100.ThresholdPct)
	}

	// Ensure no duplicate extra event was queued.
	select {
	case extra := <-subCh:
		t.Fatalf("unexpected duplicate event: %s", string(extra.Payload))
	default:
	}

	// Release ONLY removes sbx_a after purge and clears limits from backend.
	if err := mgr.Release(ctx, "sbx_a"); err != nil {
		t.Fatal(err)
	}
	if _, ok := fb.limits[sysA]; ok {
		t.Fatalf("expected sysA kernel limits cleared on release")
	}
	if _, err := mgr.GetAllocation(ctx, "sbx_a"); !errors.Is(err, ErrNotFound) && !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("expected ErrNotFound after release, got %v", err)
	}
	// Newly allocated sandbox after purge can cleanly reuse freed (sysA, homeA).
	sysC, homeC, err := mgr.Allocate(ctx, "sbx_c")
	if err != nil || sysC != sysA || homeC != homeA {
		t.Fatalf("expected purged IDs (%d,%d) reusable, got (%d,%d) err=%v", sysA, homeA, sysC, homeC, err)
	}
}

func TestSoftDUWalkAndEnforcement(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	sbID := "sbx_softdu"
	sbDir := filepath.Join(tmp, "sandboxes", sbID)
	for _, sub := range []string{"upper", "work", "home", "rootfs"} {
		if err := os.MkdirAll(filepath.Join(sbDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Put a huge file inside rootfs/ (must NEVER be counted!) and symlinks in home/.
	if err := os.WriteFile(filepath.Join(sbDir, "rootfs", "ignored.bin"), make([]byte, 4*1024*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "upper", "sys.bin"), make([]byte, 600*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "home", "data.bin"), make([]byte, 600*1024), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink("/etc/passwd", filepath.Join(sbDir, "home", "escape-link"))

	lookup := &fakeSandboxLookup{sbs: map[string]*sandbox.Sandbox{
		sbID: {
			ID:     sbID,
			Limits: sandbox.Limits{DiskMB: 1}, // 1 MiB budget; upper+home = 1200 KiB > 1 MiB
		},
	}}
	mgr, err := NewManager(Options{
		Mode:         ModeSoftDU,
		DataDir:      tmp,
		SandboxesDir: filepath.Join(tmp, "sandboxes"),
		DB:           st,
		Sandboxes:    lookup,
	})
	if err != nil {
		t.Fatal(err)
	}

	u, err := mgr.Usage(ctx, sbID)
	if err != nil {
		t.Fatal(err)
	}
	if u.SystemDiffBytes == 0 || u.HomeBytes == 0 || u.TotalBytes >= 3*1024*1024 {
		t.Fatalf("unexpected soft-du measurement (must exclude 4MiB rootfs): %+v", u)
	}
	if err := mgr.BeforeWrite(ctx, lookup.sbs[sbID]); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded in soft-du over-limit BeforeWrite, got %v", err)
	}
}
