package cgroup_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/cgroup"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/sandbox"
)

func seedMockCgroupScope(t *testing.T, rootDir, slice, sandboxID string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(rootDir, "cgroup.controllers"), []byte("cpuset cpu io memory pids\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sliceDir := filepath.Join(rootDir, slice)
	if err := os.MkdirAll(sliceDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sliceDir, "cgroup.controllers"), []byte("cpu io memory pids\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sliceDir, "cgroup.subtree_control"), []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}

	scopeDir := filepath.Join(sliceDir, sandboxID+".scope")
	if err := os.MkdirAll(scopeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"memory.max":       "max\n",
		"memory.high":      "max\n",
		"memory.swap.max":  "max\n",
		"memory.oom.group": "0\n",
		"memory.events":    "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
		"cpu.max":          "max 100000\n",
		"cpu.max.burst":    "0\n",
		"cpu.weight":       "100\n",
		"pids.max":         "max\n",
		"io.max":           "",
		"cgroup.freeze":    "0\n",
		"cgroup.events":    "populated 0\nfrozen 0\n",
		"cgroup.procs":     "",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(scopeDir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return scopeDir
}

func TestComputeMemoryAndCPUSpecsAndParsers(t *testing.T) {
	t.Parallel()

	mem := cgroup.ComputeMemorySpec(100)
	if mem.MaxBytes != 100*1024*1024 {
		t.Fatalf("MaxBytes = %d", mem.MaxBytes)
	}
	if mem.HighBytes%4096 != 0 {
		t.Fatalf("HighBytes %d not 4KiB aligned", mem.HighBytes)
	}
	if wantMin := (mem.MaxBytes*9)/10 - 4096; mem.HighBytes < wantMin || mem.HighBytes > (mem.MaxBytes*9)/10 {
		t.Fatalf("HighBytes = %d outside expected 90%% page-aligned window", mem.HighBytes)
	}
	if mem.SwapMax != 0 || mem.OOMGroup != 1 {
		t.Fatalf("unexpected swap/oom_group: %+v", mem)
	}

	// Burst exceeds quota (burst=2000, cpu=500 -> desired burst=150ms > quota=50ms) MUST clamp to quota=50ms.
	cpu := cgroup.ComputeCPUSpec(500, 2000)
	if cpu.QuotaUS != 50_000 || cpu.PeriodUS != 100_000 || cpu.BurstUS != 50_000 || cpu.Weight != 50 {
		t.Fatalf("ComputeCPUSpec(500, 2000) = %+v", cpu)
	}
	// Very low CPU clamps quota >= 1000us and weight >= 10.
	lowCPU := cgroup.ComputeCPUSpec(5, 10)
	if lowCPU.QuotaUS != 1000 || lowCPU.Weight != 10 || lowCPU.BurstUS != 500 {
		t.Fatalf("ComputeCPUSpec(5, 10) = %+v", lowCPU)
	}

	ev := cgroup.ParseMemoryEvents("low 1\nhigh 2\nmax 3\noom 4\noom_kill 5\noom_group_kill 1\n")
	if ev.Low != 1 || ev.High != 2 || ev.Max != 3 || ev.OOM != 4 || ev.OOMKill != 5 || ev.OOMGroupKill != 1 {
		t.Fatalf("ParseMemoryEvents = %+v", ev)
	}

	frozen, err := cgroup.ParseFreezeState("populated 1\nfrozen 1\n")
	if err != nil || !frozen {
		t.Fatalf("ParseFreezeState(frozen 1) = %v, %v", frozen, err)
	}
	frozen, err = cgroup.ParseFreezeState("populated 1\nfrozen 0\n")
	if err != nil || frozen {
		t.Fatalf("ParseFreezeState(frozen 0) = %v, %v", frozen, err)
	}
}

func TestManagerApplyLimitsFreezeWatchOOMAndSymlinkDefense(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux cgroup openat2/inotify test")
	}
	ctx := context.Background()
	root := t.TempDir()
	slice := "strata.slice"
	sbID := "sbx_cg01"
	scopeDir := seedMockCgroupScope(t, root, slice, sbID)

	bus := events.NewBus(nil, 64)
	mgr, err := cgroup.NewManager(cgroup.Options{
		RootDir: root,
		Slice:   slice,
		Bus:     bus,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	if got := mgr.RelativePath(sbID); got != "/strata.slice/sbx_cg01.scope" {
		t.Fatalf("RelativePath = %q", got)
	}

	limits := sandbox.Limits{
		MemoryMB:       512,
		CPUMillis:      1000,
		CPUBurstMillis: 2500,
		PIDs:           256,
	}
	if err := mgr.Prepare(ctx, sbID, limits); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	readVal := func(name string) string {
		t.Helper()
		b, rErr := os.ReadFile(filepath.Join(scopeDir, name))
		if rErr != nil {
			t.Fatalf("read %s: %v", name, rErr)
		}
		return strings.TrimSpace(string(b))
	}

	if got := readVal("memory.max"); got != "536870912" {
		t.Fatalf("memory.max = %q, want 536870912", got)
	}
	if got := readVal("memory.swap.max"); got != "0" {
		t.Fatalf("memory.swap.max = %q, want 0", got)
	}
	if got := readVal("memory.oom.group"); got != "1" {
		t.Fatalf("memory.oom.group = %q, want 1", got)
	}
	if got := readVal("cpu.max"); got != "100000 100000" {
		t.Fatalf("cpu.max = %q, want 100000 100000", got)
	}
	// Burst clamped to quota (100000) even when CPUBurstMillis - CPUMillis = 1500ms.
	if got := readVal("cpu.max.burst"); got != "100000" {
		t.Fatalf("cpu.max.burst = %q, want clamped 100000", got)
	}
	if got := readVal("cpu.weight"); got != "100" {
		t.Fatalf("cpu.weight = %q, want 100", got)
	}
	if got := readVal("pids.max"); got != "256" {
		t.Fatalf("pids.max = %q, want 256", got)
	}
	sliceSubtree, rErr := os.ReadFile(filepath.Join(root, slice, "cgroup.subtree_control"))
	if rErr != nil {
		t.Fatalf("read slice cgroup.subtree_control: %v", rErr)
	}
	if got := strings.TrimSpace(string(sliceSubtree)); !strings.Contains(got, "+cpu") || !strings.Contains(got, "+memory") || !strings.Contains(got, "+pids") {
		t.Fatalf("slice cgroup.subtree_control = %q", got)
	}

	// Scale limits down cleanly.
	if err := mgr.ApplyLimits(ctx, sbID, sandbox.Limits{
		MemoryMB:       256,
		CPUMillis:      250,
		CPUBurstMillis: 500,
		PIDs:           64,
	}); err != nil {
		t.Fatalf("ApplyLimits scale down: %v", err)
	}
	if got := readVal("cpu.max"); got != "25000 100000" {
		t.Fatalf("scaled cpu.max = %q, want 25000 100000", got)
	}
	if got := readVal("cpu.max.burst"); got != "25000" {
		t.Fatalf("scaled cpu.max.burst = %q, want 25000", got)
	}
	if got := readVal("pids.max"); got != "64" {
		t.Fatalf("scaled pids.max = %q, want 64", got)
	}

	// Freeze / Thaw updates cgroup.freeze and checks cgroup.events frozen state.
	evPath := filepath.Join(scopeDir, "cgroup.events")
	go func() {
		for i := 0; i < 40; i++ {
			b, _ := os.ReadFile(filepath.Join(scopeDir, "cgroup.freeze"))
			if strings.TrimSpace(string(b)) == "1" {
				_ = os.WriteFile(evPath, []byte("populated 1\nfrozen 1\n"), 0o644)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if err := mgr.Freeze(ctx, sbID); err != nil {
		t.Fatalf("Freeze: %v", err)
	}
	frozen, err := mgr.IsFrozen(ctx, sbID)
	if err != nil || !frozen {
		t.Fatalf("IsFrozen after Freeze = %v, %v", frozen, err)
	}

	go func() {
		for i := 0; i < 40; i++ {
			b, _ := os.ReadFile(filepath.Join(scopeDir, "cgroup.freeze"))
			if strings.TrimSpace(string(b)) == "0" {
				_ = os.WriteFile(evPath, []byte("populated 1\nfrozen 0\n"), 0o644)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if err := mgr.Thaw(ctx, sbID); err != nil {
		t.Fatalf("Thaw: %v", err)
	}
	frozen, err = mgr.IsFrozen(ctx, sbID)
	if err != nil || frozen {
		t.Fatalf("IsFrozen after Thaw = %v, %v", frozen, err)
	}

	// WatchOOM receives memory.events increment and publishes sandbox.oom event.
	sub, unsub := bus.Subscribe(events.Filter{SandboxID: sbID, TypePrefix: events.EventSandboxOOM})
	defer unsub()
	if err := mgr.WatchOOM("u_cg", sbID); err != nil {
		t.Fatalf("WatchOOM: %v", err)
	}

	time.Sleep(30 * time.Millisecond)
	select {
	case unexpected := <-sub:
		t.Fatalf("unexpected OOM event before counter increment: %+v", unexpected)
	default:
	}

	if err := os.WriteFile(filepath.Join(scopeDir, "memory.events"), []byte("low 0\nhigh 1\nmax 2\noom 1\noom_kill 1\noom_group_kill 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	select {
	case ev := <-sub:
		if ev.Type != events.EventSandboxOOM || ev.OwnerID != "u_cg" || ev.SandboxID != sbID {
			t.Fatalf("unexpected OOM event: %+v", ev)
		}
		var payload map[string]any
		if err := json.Unmarshal(ev.Payload, &payload); err != nil {
			t.Fatalf("decode OOM payload: %v", err)
		}
		if payload["oom_kill"] != float64(1) {
			t.Fatalf("expected oom_kill=1 in payload, got %+v", payload)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for EventSandboxOOM")
	}

	scopes, err := mgr.ListScopes(ctx)
	if err != nil || !slices.Equal(scopes, []string{sbID}) {
		t.Fatalf("ListScopes = %v, %v, want [%s]", scopes, err, sbID)
	}

	// Negative tests: traversal IDs and symlinked attribute/scope paths rejected.
	for _, badID := range []string{"", "../etc", "a/b", "sb..1"} {
		if err := mgr.ApplyLimits(ctx, badID, limits); err == nil {
			t.Fatalf("expected error for invalid sandbox id %q", badID)
		}
	}

	symScopeID := "sbx_sym"
	outside := t.TempDir()
	outsideScope := filepath.Join(outside, "evil")
	if err := os.MkdirAll(outsideScope, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideScope, filepath.Join(root, slice, symScopeID+".scope")); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ApplyLimits(ctx, symScopeID, limits); err == nil {
		t.Fatal("expected symlinked cgroup scope directory to be rejected by RESOLVE_NO_SYMLINKS")
	}

	// Symlinked control file inside real scope must be rejected.
	_ = os.Remove(filepath.Join(scopeDir, "memory.max"))
	if err := os.Symlink(filepath.Join(outside, "target"), filepath.Join(scopeDir, "memory.max")); err != nil {
		t.Fatal(err)
	}
	if err := mgr.ApplyLimits(ctx, sbID, limits); err == nil {
		t.Fatal("expected symlinked memory.max to be rejected")
	}

	// Destroy stops watcher cleanly and removes scope.
	_ = os.Remove(filepath.Join(scopeDir, "memory.max"))
	_ = os.WriteFile(filepath.Join(scopeDir, "memory.max"), []byte("1\n"), 0o644)
	if err := os.RemoveAll(scopeDir); err != nil {
		t.Fatal(err)
	}
	if err := mgr.Destroy(ctx, sbID); !errors.Is(err, nil) {
		t.Fatalf("Destroy idempotent err = %v", err)
	}
}
