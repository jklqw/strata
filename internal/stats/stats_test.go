package stats

import (
	"context"
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/sandbox"
)

type fakeSandboxSource struct {
	list []*sandbox.Sandbox
}

func (f *fakeSandboxSource) List(_ context.Context, _ sandbox.ListFilter) ([]*sandbox.Sandbox, error) {
	return f.list, nil
}

type fakeCgroupReader struct {
	snap map[string]CgroupSnapshot
	err  map[string]error
}

func (f *fakeCgroupReader) Read(id string) (CgroupSnapshot, error) {
	if e, ok := f.err[id]; ok {
		return CgroupSnapshot{}, e
	}
	return f.snap[id], nil
}

type fakeNetReader struct {
	nc map[string]NetCounters
}

func (f *fakeNetReader) Read(id string) (NetCounters, error) {
	return f.nc[id], nil
}

type fakeDiskReader struct {
	calls atomic.Int64
	usage *quota.Usage
}

func (f *fakeDiskReader) Usage(_ context.Context, _ string) (*quota.Usage, error) {
	f.calls.Add(1)
	return f.usage, nil
}

func TestParseCgroupFixturesAndEdgeCases(t *testing.T) {
	files := map[string][]byte{
		"memory.current": []byte("104857600\n"),
		"memory.peak":    []byte("209715200\n"),
		"memory.max":     []byte("max\n"),
		"memory.events":  []byte("low 0\nhigh 7\nmax 2\noom 1\nbadline\nneg -5\n"),
		"cpu.stat":       []byte("usage_usec 5000000\nuser_usec 4000000\nthrottled_usec 1234\n"),
		"io.stat":        []byte("8:0 rbytes=1000 wbytes=2000 rios=10\n259:0 rbytes=500 wbytes=3000\nmalformed\n"),
		"pids.current":   []byte("42\n"),
	}
	snap := ParseCgroupFiles(files)
	if snap.MemCurrentBytes != 104857600 || snap.MemPeakBytes != 209715200 || snap.MemLimitBytes != 0 {
		t.Fatalf("unexpected memory parse: %+v", snap)
	}
	if snap.MemHighEvents != 7 || snap.CPUUsageUsec != 5000000 || snap.CPUThrottledUsec != 1234 {
		t.Fatalf("unexpected cpu/events parse: %+v", snap)
	}
	if snap.IOReadBytes != 1500 || snap.IOWriteBytes != 5000 || snap.PIDsCurrent != 42 {
		t.Fatalf("unexpected io/pids parse: %+v", snap)
	}
}

func TestCollectorRatesResetsRingCacheAndShutdown(t *testing.T) {
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	sb := &sandbox.Sandbox{
		ID:      "sbx_test00000000000000000001",
		OwnerID: "owner-1",
		State:   sandbox.StateRunning,
		Limits:  sandbox.Limits{MemoryMB: 512, CPUMillis: 500},
	}
	cg := &fakeCgroupReader{
		snap: map[string]CgroupSnapshot{
			sb.ID: {MemCurrentBytes: 100, CPUUsageUsec: 1_000_000, IOReadBytes: 1000, IOWriteBytes: 2000},
		},
	}
	nr := &fakeNetReader{
		nc: map[string]NetCounters{sb.ID: {RxBytes: 500, TxBytes: 1000}},
	}
	dr := &fakeDiskReader{
		usage: &quota.Usage{HomeBytes: 4096, SystemDiffBytes: 8192, LimitBytes: 1024 * 1024},
	}

	col := NewCollector(Options{
		Sandboxes:    &fakeSandboxSource{list: []*sandbox.Sandbox{sb}},
		Cgroups:      cg,
		Net:          nr,
		Disk:         dr,
		Interval:     5 * time.Second,
		RingCapacity: 3,
		DiskCacheTTL: 30 * time.Second,
		Now:          func() time.Time { return now },
	})

	ch, unsub := col.Subscribe(sb.ID, 1)
	defer unsub()

	// Sample 1: baseline counters (rates = 0).
	col.CollectOnce(context.Background())
	// Sample 2: +5s, 2.5s CPU on 0.5 core => 100% normalized.
	now = now.Add(5 * time.Second)
	cg.snap[sb.ID] = CgroupSnapshot{MemCurrentBytes: 200, CPUUsageUsec: 3_500_000, IOReadBytes: 6000, IOWriteBytes: 7000}
	nr.nc[sb.ID] = NetCounters{RxBytes: 1500, TxBytes: 3500}
	col.CollectOnce(context.Background())

	s, ok := col.Latest(sb.ID)
	if !ok {
		t.Fatal("expected latest sample")
	}
	if s.CPUPercent != 100.0 || s.IOReadBPS != 1000 || s.IOWriteBPS != 1000 || s.NetRxBPS != 200 || s.NetTxBPS != 500 {
		t.Fatalf("unexpected rates: %+v", s)
	}
	if dr.calls.Load() != 1 {
		t.Fatalf("expected disk cache hit (1 call), got %d", dr.calls.Load())
	}

	// Sample 3: counter reset => rates stay 0, never negative.
	now = now.Add(5 * time.Second)
	cg.snap[sb.ID] = CgroupSnapshot{MemCurrentBytes: 150, CPUUsageUsec: 100_000, IOReadBytes: 50, IOWriteBytes: 50}
	col.CollectOnce(context.Background())
	sReset, _ := col.Latest(sb.ID)
	if sReset.CPUPercent != 0 || sReset.IOReadBPS != 0 || sReset.IOWriteBPS != 0 {
		t.Fatalf("expected zero rates on counter reset, got %+v", sReset)
	}

	// Sample 4: ring capacity = 3 evicts oldest sample.
	now = now.Add(5 * time.Second)
	col.CollectOnce(context.Background())
	hist := col.History(sb.ID, 0)
	if len(hist) != 3 {
		t.Fatalf("expected ring size 3, got %d", len(hist))
	}

	// Disappearing cgroup does not error or overwrite ring.
	cg.err = map[string]error{sb.ID: ErrNotFound}
	now = now.Add(5 * time.Second)
	col.CollectOnce(context.Background())

	// Non-blocking subscriber channel didn't block collector.
	select {
	case <-ch:
	default:
		t.Fatal("expected at least one buffered sample on subscriber channel")
	}

	// Start/Close without goroutine leak.
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	col.Start(ctx)
	time.Sleep(20 * time.Millisecond)
	cancel()
	col.Close()
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", before, after)
	}
}

func BenchmarkCollector200Sandboxes(b *testing.B) {
	list := make([]*sandbox.Sandbox, 200)
	snaps := make(map[string]CgroupSnapshot, 200)
	ncs := make(map[string]NetCounters, 200)
	for i := 0; i < 200; i++ {
		id := fmt.Sprintf("sbx_bench%019d", i)
		list[i] = &sandbox.Sandbox{
			ID:      id,
			OwnerID: fmt.Sprintf("owner-%d", i%10),
			State:   sandbox.StateRunning,
			Limits:  sandbox.Limits{MemoryMB: 512, CPUMillis: 500},
		}
		snaps[id] = CgroupSnapshot{MemCurrentBytes: 1024, CPUUsageUsec: int64(i * 1000)}
		ncs[id] = NetCounters{RxBytes: int64(i * 100), TxBytes: int64(i * 200)}
	}
	col := NewCollector(Options{
		Sandboxes: &fakeSandboxSource{list: list},
		Cgroups:   &fakeCgroupReader{snap: snaps},
		Net:       &fakeNetReader{nc: ncs},
		Disk:      &fakeDiskReader{usage: &quota.Usage{HomeBytes: 100, SystemDiffBytes: 200}},
	})
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		col.CollectOnce(ctx)
	}
}
