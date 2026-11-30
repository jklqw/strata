package store_test

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/store"
)

func TestOpenAndMigrateEmptyDB(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	dbPath := filepath.Join(t.TempDir(), "nested", "strata.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("Open(%q) failed: %v", dbPath, err)
	}
	defer func() { _ = st.Close() }()

	mode, err := st.JournalMode(ctx)
	if err != nil {
		t.Fatalf("JournalMode failed: %v", err)
	}
	if mode != "wal" {
		t.Fatalf("journal_mode = %q, want wal", mode)
	}

	busyMS, err := st.BusyTimeoutMS(ctx)
	if err != nil {
		t.Fatalf("BusyTimeoutMS failed: %v", err)
	}
	if busyMS != store.DefaultBusyTimeoutMS {
		t.Fatalf("busy_timeout = %d, want %d", busyMS, store.DefaultBusyTimeoutMS)
	}

	requiredTables := []string{
		"schema_migrations",
		"owners",
		"layers",
		"images",
		"sandboxes",
		"checkpoints",
		"chunk_refs",
		"jobs",
		"events",
		"ipam",
		"audit",
		"sandbox_mounts",
		"subid_allocations",
		"runtime_containers",
	}
	for _, tbl := range requiredTables {
		ok, err := st.TableExists(ctx, tbl)
		if err != nil {
			t.Fatalf("TableExists(%q) failed: %v", tbl, err)
		}
		if !ok {
			t.Fatalf("expected table %q to exist after migration", tbl)
		}
	}

	applied, err := st.AppliedMigrations(ctx)
	if err != nil {
		t.Fatalf("AppliedMigrations failed: %v", err)
	}
	if len(applied) < 4 || applied[0].Version != 1 || applied[1].Version != 2 || applied[2].Version != 3 || applied[3].Version != 4 {
		t.Fatalf("applied migrations = %+v, want versions 1, 2, 3, 4, ...", applied)
	}

	// Re-running Migrate must be idempotent.
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("idempotent Migrate failed: %v", err)
	}
}

func TestOpenInMemoryAndConcurrentAccess(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:) failed: %v", err)
	}
	defer func() { _ = st.Close() }()

	var wg sync.WaitGroup
	const workers = 16
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			now := time.Now().UTC().Unix()
			_, err := st.DB().ExecContext(
				ctx,
				`INSERT INTO owners (id, next_uid, key_version, created_at, updated_at) VALUES (?, ?, 1, ?, ?)`,
				fmt.Sprintf("owner_%d", id), 10000+id, now, now,
			)
			if err != nil {
				t.Errorf("concurrent insert owner_%d failed: %v", id, err)
			}
		}(i)
	}
	wg.Wait()

	var count int
	if err := st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM owners`).Scan(&count); err != nil {
		t.Fatalf("count owners failed: %v", err)
	}
	if count != workers {
		t.Fatalf("owners count = %d, want %d", count, workers)
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	ctx := context.Background()
	if _, err := store.Open(ctx, "   "); err == nil {
		t.Fatal("expected error on empty path")
	}
}
