package userns_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/userns"
)

func TestPoolHostOverlapAvoidancePersistenceAndReleaseGuard(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()

	dbPath := filepath.Join(root, "strata.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}

	subuid := filepath.Join(root, "subuid")
	subgid := filepath.Join(root, "subgid")
	// Slot 0 [200000, 265536) collides with host subuid; slot 2 [331072, 396608) collides with host subgid.
	if err := os.WriteFile(subuid, []byte("alice:100000:65536\nbob:200000:65536\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subgid, []byte("grp1:350000:1000\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sandboxesDir := filepath.Join(root, "sandboxes")
	// Slot 3 [396608, 462144) overlaps daemon UID 400000.
	pool, err := userns.NewPool(userns.PoolOptions{
		DB: st,
		Pool: config.UsernsPoolConfig{
			Base:  200000,
			Size:  65536,
			Count: 5, // slots 0..4; valid non-overlapping slots: 1 and 4
		},
		SandboxesDir: sandboxesDir,
		SubUIDPath:   subuid,
		SubGIDPath:   subgid,
		DaemonIDs:    []uint32{400000},
	})
	if err != nil {
		t.Fatal(err)
	}

	// First allocation skips slot 0 and picks slot 1 (265536).
	slot1, base1, err := pool.Allocate(ctx, "sb_a")
	if err != nil {
		t.Fatalf("Allocate sb_a: %v", err)
	}
	if slot1 != 1 || base1 != 265536 {
		t.Fatalf("sb_a = (slot=%d base=%d), want (1, 265536)", slot1, base1)
	}
	// Idempotent repeat allocation returns same slot.
	slot1Again, base1Again, err := pool.Allocate(ctx, "sb_a")
	if err != nil || slot1Again != slot1 || base1Again != base1 {
		t.Fatalf("idempotent Allocate sb_a = (%d, %d, %v), want (%d, %d, nil)", slot1Again, base1Again, err, slot1, base1)
	}

	// Second allocation skips slots 2 and 3, picking slot 4 (462144).
	slot2, base2, err := pool.Allocate(ctx, "sb_b")
	if err != nil {
		t.Fatalf("Allocate sb_b: %v", err)
	}
	if slot2 != 4 || base2 != 462144 {
		t.Fatalf("sb_b = (slot=%d base=%d), want (4, 462144)", slot2, base2)
	}

	// Pool exhaustion on third allocation.
	if _, _, err := pool.Allocate(ctx, "sb_c"); !errors.Is(err, userns.ErrPoolExhausted) {
		t.Fatalf("expected ErrPoolExhausted, got %v", err)
	}

	// Reopening SQLite DB retains existing allocations without reuse.
	_ = st.Close()
	st2, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st2.Close() }()
	pool2, err := userns.NewPool(userns.PoolOptions{
		DB:           st2,
		Pool:         config.UsernsPoolConfig{Base: 200000, Size: 65536, Count: 5},
		SandboxesDir: sandboxesDir,
		SubUIDPath:   subuid,
		SubGIDPath:   subgid,
		DaemonIDs:    []uint32{400000},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := pool2.Allocate(ctx, "sb_c"); !errors.Is(err, userns.ErrPoolExhausted) {
		t.Fatalf("expected persisted exhaustion across DB reopen, got %v", err)
	}

	// Guard: Release MUST refuse while sandbox data directory exists.
	sbADir := filepath.Join(sandboxesDir, "sb_a")
	if err := os.MkdirAll(sbADir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := pool2.Release(ctx, "sb_a"); !errors.Is(err, userns.ErrSandboxDataExists) {
		t.Fatalf("expected ErrSandboxDataExists when directory exists, got %v", err)
	}

	// Remove data directory -> Release succeeds -> slot 1 becomes reusable for sb_c.
	if err := os.RemoveAll(sbADir); err != nil {
		t.Fatal(err)
	}
	if err := pool2.Release(ctx, "sb_a"); err != nil {
		t.Fatalf("Release after data removed failed: %v", err)
	}
	slot3, base3, err := pool2.Allocate(ctx, "sb_c")
	if err != nil {
		t.Fatalf("Allocate after purge failed: %v", err)
	}
	if slot3 != 1 || base3 != 265536 {
		t.Fatalf("reallocated sb_c = (%d, %d), want (1, 265536)", slot3, base3)
	}
}

func TestPoolConcurrentRaceSafety(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	root := t.TempDir()

	st, err := store.Open(ctx, filepath.Join(root, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	pool, err := userns.NewPool(userns.PoolOptions{
		DB:         st,
		Pool:       config.UsernsPoolConfig{Base: 200000, Size: 65536, Count: 128},
		SubUIDPath: filepath.Join(root, "missing_subuid"),
		SubGIDPath: filepath.Join(root, "missing_subgid"),
		DaemonIDs:  []uint32{0},
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 32
	var wg sync.WaitGroup
	var mu sync.Mutex
	seenSlots := make(map[int64]string)
	seenBases := make(map[uint32]string)

	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("sb_conc_%02d", idx)
			slot, base, aErr := pool.Allocate(ctx, id)
			if aErr != nil {
				t.Errorf("concurrent Allocate %s: %v", id, aErr)
				return
			}
			mu.Lock()
			if prev, dup := seenSlots[slot]; dup {
				t.Errorf("duplicate slot %d allocated to %s and %s", slot, prev, id)
			}
			if prev, dup := seenBases[base]; dup {
				t.Errorf("duplicate uid_base %d allocated to %s and %s", base, prev, id)
			}
			seenSlots[slot] = id
			seenBases[base] = id
			mu.Unlock()
		}(i)
	}
	wg.Wait()

	if len(seenSlots) != workers {
		t.Fatalf("allocated %d unique slots, want %d", len(seenSlots), workers)
	}
}

func TestWriteProcIDMapsAt(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	pidDir := filepath.Join(procRoot, "4242")
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := userns.WriteProcIDMapsAt(procRoot, 4242, 265536, 65536); err != nil {
		t.Fatalf("WriteProcIDMapsAt: %v", err)
	}
	uidMap, err := os.ReadFile(filepath.Join(pidDir, "uid_map"))
	if err != nil {
		t.Fatal(err)
	}
	gidMap, err := os.ReadFile(filepath.Join(pidDir, "gid_map"))
	if err != nil {
		t.Fatal(err)
	}
	want := "0 265536 65536\n"
	if string(uidMap) != want || string(gidMap) != want {
		t.Fatalf("maps = (%q, %q), want %q", string(uidMap), string(gidMap), want)
	}
}
