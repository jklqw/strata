package gc_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/gc"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

type spyBlobStore struct {
	inner       blobstore.BlobStore
	mu          sync.Mutex
	listedCalls map[string]int
	delCalls    map[string]int
	failListFor map[string]error
	overrideUse map[string]int64
}

func newSpyBlobStore(inner blobstore.BlobStore) *spyBlobStore {
	return &spyBlobStore{
		inner:       inner,
		listedCalls: make(map[string]int),
		delCalls:    make(map[string]int),
		failListFor: make(map[string]error),
		overrideUse: make(map[string]int64),
	}
}

func (s *spyBlobStore) Check(ctx context.Context, ownerID string, ids []string) ([]string, error) {
	return s.inner.Check(ctx, ownerID, ids)
}
func (s *spyBlobStore) Get(ctx context.Context, ownerID, id string) (io.ReadCloser, error) {
	return s.inner.Get(ctx, ownerID, id)
}
func (s *spyBlobStore) Put(ctx context.Context, ownerID, id string, r io.Reader, size int64) error {
	return s.inner.Put(ctx, ownerID, id, r, size)
}
func (s *spyBlobStore) Delete(ctx context.Context, ownerID, id string) error {
	s.mu.Lock()
	s.delCalls[ownerID]++
	s.mu.Unlock()
	return s.inner.Delete(ctx, ownerID, id)
}
func (s *spyBlobStore) List(ctx context.Context, ownerID, prefix, cursor string) ([]string, string, error) {
	s.mu.Lock()
	s.listedCalls[ownerID]++
	fErr := s.failListFor[ownerID]
	s.mu.Unlock()
	if fErr != nil {
		return nil, "", fErr
	}
	return s.inner.List(ctx, ownerID, prefix, cursor)
}
func (s *spyBlobStore) Usage(ctx context.Context, ownerID string) (int64, error) {
	s.mu.Lock()
	u, ok := s.overrideUse[ownerID]
	s.mu.Unlock()
	if ok {
		return u, nil
	}
	return s.inner.Usage(ctx, ownerID)
}

func testID(tag string) string {
	sum := sha256.Sum256([]byte(tag))
	return hex.EncodeToString(sum[:])
}

func setupGCEnv(t *testing.T, grace time.Duration, minFrac float64, minStore int) (*store.Store, *spyBlobStore, *events.Bus, *gc.OwnerLocks, *gc.Service, *time.Time) {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()

	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	lfs, err := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lfs.Close() })

	spy := newSpyBlobStore(lfs)
	bus := events.NewBus(db, 1024)
	locks := gc.NewOwnerLocks()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)

	svc, err := gc.NewService(gc.Options{
		DB:                       db,
		BlobStore:                spy,
		OwnerLocks:               locks,
		Bus:                      bus,
		Grace:                    grace,
		MinReferencedFraction:    minFrac,
		MinStoreForFractionBrake: minStore,
		BatchSize:                4,
		MaxDeletesPerSec:         10000,
		Now:                      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return db, spy, bus, locks, svc, &now
}

func insertChunkBlob(t *testing.T, ctx context.Context, db *store.Store, bs blobstore.BlobStore, ownerID, chunkID string, size int, now time.Time) {
	t.Helper()
	payload := bytes.Repeat([]byte{0x5a}, size)
	if err := bs.Put(ctx, ownerID, chunkID, bytes.NewReader(payload), int64(size)); err != nil {
		t.Fatal(err)
	}
	nowNs := now.UTC().UnixNano()
	if _, err := db.DB().ExecContext(
		ctx,
		`INSERT INTO chunks (owner_id, chunk_id, size_bytes, first_seen_at, last_seen_at, first_unreferenced_at)
		 VALUES (?, ?, ?, ?, ?, NULL)
		 ON CONFLICT(owner_id, chunk_id) DO UPDATE SET size_bytes = excluded.size_bytes, last_seen_at = excluded.last_seen_at`,
		ownerID, chunkID, size, nowNs, nowNs,
	); err != nil {
		t.Fatal(err)
	}
}

func insertCheckpointWithChunks(t *testing.T, ctx context.Context, db *store.Store, ownerID, sbxID, ckptID string, seq int64, chunkIDs []string, size int, now time.Time) {
	t.Helper()
	nowNs := now.UTC().UnixNano()
	_, _ = db.DB().ExecContext(ctx, `INSERT OR IGNORE INTO owners (id, next_uid, key_version, created_at, updated_at) VALUES (?, 10000, 1, ?, ?)`, ownerID, nowNs, nowNs)
	if _, err := db.DB().ExecContext(
		ctx,
		`INSERT INTO checkpoints (
			id, sandbox_id, owner_id, seq, scope, kind, label, pinned,
			manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
			base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at
		) VALUES (?, ?, ?, ?, 'home', 'auto', '', 0, ?, ?, '', ?, '', 1, ?, ?, 'completed', '{}', ?, ?)`,
		ckptID, sbxID, ownerID, seq, chunkIDs[0], chunkIDs[0], chunkIDs[0], size*len(chunkIDs), size*len(chunkIDs), nowNs, nowNs,
	); err != nil {
		t.Fatal(err)
	}
	for _, cid := range chunkIDs {
		if _, err := db.DB().ExecContext(
			ctx,
			`INSERT OR IGNORE INTO chunk_refs (owner_id, chunk_id, checkpoint_id, size_bytes, created_at) VALUES (?, ?, ?, ?, ?)`,
			ownerID, cid, ckptID, size, nowNs,
		); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGCGracePeriodFloorAndTwoPassTombstone(t *testing.T) {
	ctx := context.Background()
	// Configure an unsafe 1s grace -> must enforce MinGraceFloor (10m).
	db, spy, _, _, svc, now := setupGCEnv(t, 1*time.Second, 0.10, 100)
	if svc.EffectiveGrace() < gc.MinGraceFloor {
		t.Fatalf("expected enforced grace >= %v, got %v", gc.MinGraceFloor, svc.EffectiveGrace())
	}

	cKeep := testID("keep-1")
	cUnref := testID("unref-1")
	cReref := testID("reref-1")
	insertChunkBlob(t, ctx, db, spy, "u_a", cKeep, 1024, *now)
	insertChunkBlob(t, ctx, db, spy, "u_a", cUnref, 2048, *now)
	insertChunkBlob(t, ctx, db, spy, "u_a", cReref, 4096, *now)
	insertCheckpointWithChunks(t, ctx, db, "u_a", "sbx_1", "ckpt_1", 1, []string{cKeep}, 1024, *now)

	// Pass 1: marks tombstones for cUnref and cReref, deletes nothing.
	rep1, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_a"})
	if err != nil {
		t.Fatal(err)
	}
	if rep1.TotalDeleted != 0 || rep1.Owners[0].TombstonedNew != 2 || rep1.Owners[0].PendingGraceCount != 2 {
		t.Fatalf("unexpected pass 1 report: %+v", rep1)
	}

	// Re-reference cReref before grace expires; advance 5m (still inside 10m floor).
	*now = now.Add(5 * time.Minute)
	insertCheckpointWithChunks(t, ctx, db, "u_a", "sbx_1", "ckpt_2", 2, []string{cKeep, cReref}, 1024, *now)
	repMid, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_a"})
	if err != nil {
		t.Fatal(err)
	}
	if repMid.TotalDeleted != 0 || repMid.TotalPendingGrace != 1 {
		t.Fatalf("expected 0 deleted and 1 pending grace inside floor, got %+v", repMid)
	}

	// Advance past floor -> dry-run reports cUnref only, deletes nothing.
	*now = now.Add(6 * time.Minute)
	repDry, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_a", DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if repDry.TotalDeleted != 0 || repDry.TotalWouldDelete != 1 || repDry.TotalWouldFree != 2048 {
		t.Fatalf("unexpected dry-run report: %+v", repDry)
	}

	// Pass 2: real GC deletes ONLY cUnref and keeps cKeep + cReref!
	rep2, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_a"})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.TotalDeleted != 1 || rep2.TotalFreedBytes != 2048 {
		t.Fatalf("unexpected pass 2 report: %+v", rep2)
	}
	missing, _ := spy.Check(ctx, "u_a", []string{cKeep, cReref, cUnref})
	if len(missing) != 1 || missing[0] != cUnref {
		t.Fatalf("expected only %s deleted, missing=%v", cUnref, missing)
	}
}

func TestGCSanityBrakeAndCrossOwnerIsolation(t *testing.T) {
	ctx := context.Background()
	db, spy, _, _, svc, now := setupGCEnv(t, 24*time.Hour, 0.25, 4)

	// 1. Cross-owner isolation: owner u_bob has unreferenced expired blob, owner u_alice runs GC.
	bBob := testID("bob-unref")
	insertChunkBlob(t, ctx, db, spy, "u_bob", bBob, 512, *now)
	bAliceRef := testID("alice-ref")
	bAliceUnref := testID("alice-unref")
	insertChunkBlob(t, ctx, db, spy, "u_alice", bAliceRef, 1024, *now)
	insertChunkBlob(t, ctx, db, spy, "u_alice", bAliceUnref, 1024, *now)
	insertCheckpointWithChunks(t, ctx, db, "u_alice", "sbx_a", "ckpt_a1", 1, []string{bAliceRef}, 1024, *now)

	// Run GC for u_alice only; spy must NEVER list or delete u_bob.
	if _, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_alice"}); err != nil {
		t.Fatal(err)
	}
	spy.mu.Lock()
	bobListed := spy.listedCalls["u_bob"]
	bobDel := spy.delCalls["u_bob"]
	spy.mu.Unlock()
	if bobListed != 0 || bobDel != 0 {
		t.Fatalf("cross-owner leak: u_bob listed=%d deleted=%d", bobListed, bobDel)
	}

	// 2. Empty referenced set sanity brake on u_bob -> refuses without force, succeeds with force + audit.
	_, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_bob"})
	if !errors.Is(err, gc.ErrSanityBrake) {
		t.Fatalf("expected ErrSanityBrake for empty referenced set, got %v", err)
	}
	// Mark with force=true, advance 25h, sweep with force=true -> deletes bBob and writes audit.
	if _, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_bob", Force: true, Actor: "ops"}); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(25 * time.Hour)
	repBob, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_bob", Force: true, Actor: "ops"})
	if err != nil || repBob.TotalDeleted != 1 {
		t.Fatalf("expected forced sweep to delete 1 bob blob, got rep=%+v err=%v", repBob, err)
	}
	var auditCnt int
	_ = db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE owner_id = 'u_bob' AND action = 'gc.force_sweep' AND outcome = 'forced'`).Scan(&auditCnt)
	if auditCnt == 0 {
		t.Fatalf("expected audit row for forced GC sanity brake override")
	}

	// 3. Fraction brake: 1 referenced vs 5 unreferenced (ratio 1/6 < 0.25 with minStore=4) -> blocked.
	for i := range 5 {
		insertChunkBlob(t, ctx, db, spy, "u_frac", testID(fmt.Sprintf("frac-unref-%d", i)), 256, *now)
	}
	fRef := testID("frac-ref")
	insertChunkBlob(t, ctx, db, spy, "u_frac", fRef, 256, *now)
	insertCheckpointWithChunks(t, ctx, db, "u_frac", "sbx_f", "ckpt_f1", 1, []string{fRef}, 256, *now)
	if _, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_frac"}); !errors.Is(err, gc.ErrSanityBrake) {
		t.Fatalf("expected fraction sanity brake, got %v", err)
	}

	// 4. Missing referenced chunk in store -> sanity brake.
	mRef := testID("missing-in-store")
	insertCheckpointWithChunks(t, ctx, db, "u_miss", "sbx_m", "ckpt_m1", 1, []string{mRef}, 256, *now)
	if _, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_miss"}); !errors.Is(err, gc.ErrSanityBrake) {
		t.Fatalf("expected missing-referenced-chunk sanity brake, got %v", err)
	}

	// 5. Mark phase List error -> aborts without deleting.
	spy.mu.Lock()
	spy.failListFor["u_alice"] = errors.New("store unreachable")
	spy.mu.Unlock()
	if _, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_alice"}); err == nil {
		t.Fatalf("expected mark error to abort GC")
	}
	spy.mu.Lock()
	delete(spy.failListFor, "u_alice")
	spy.mu.Unlock()
}

func TestGCCrashDuringSweepAndGenerationAbort(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	lfs, err := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lfs.Close() })

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var faultOnCall atomic.Int32
	svc, err := gc.NewService(gc.Options{
		DB:                       db,
		BlobStore:                lfs,
		Grace:                    24 * time.Hour,
		MinReferencedFraction:    0.05,
		MinStoreForFractionBrake: 100,
		BatchSize:                2,
		MaxDeletesPerSec:         10000,
		Now:                      func() time.Time { return now },
		FaultHook: func(phase, _ string) error {
			if phase == "gc_sweep" && faultOnCall.Add(1) == 2 {
				return errors.New("simulated SIGKILL mid-sweep")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	ref := testID("crash-ref")
	insertChunkBlob(t, ctx, db, lfs, "u_crash", ref, 512, now)
	insertCheckpointWithChunks(t, ctx, db, "u_crash", "sbx_c", "ckpt_c1", 1, []string{ref}, 512, now)
	var unrefs []string
	for i := range 3 {
		id := testID(fmt.Sprintf("crash-unref-%d", i))
		unrefs = append(unrefs, id)
		insertChunkBlob(t, ctx, db, lfs, "u_crash", id, 512, now)
	}

	// Pass 1 tombstone -> advance 25h -> crash on 2nd delete in Pass 2!
	if _, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_crash"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(25 * time.Hour)
	repCrash, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_crash"})
	if err == nil || !repCrash.Owners[0].Aborted || repCrash.TotalDeleted != 1 {
		t.Fatalf("expected crash after 1st delete, got rep=%+v err=%v", repCrash, err)
	}

	// Resume sweep -> remaining 2 unreferenced chunks deleted, ref untouched.
	faultOnCall.Store(100)
	repResume, err := svc.Run(ctx, gc.RunRequest{OwnerID: "u_crash"})
	if err != nil || repResume.TotalDeleted != 2 {
		t.Fatalf("expected resume to delete remaining 2 chunks, got rep=%+v err=%v", repResume, err)
	}
	missing, _ := lfs.Check(ctx, "u_crash", append([]string{ref}, unrefs...))
	if len(missing) != 3 {
		t.Fatalf("expected 3 unrefs deleted and ref intact, missing=%v", missing)
	}
}

func TestGCModelBasedRandomized(t *testing.T) {
	ctx := context.Background()
	db, spy, _, _, svc, now := setupGCEnv(t, 24*time.Hour, 0.01, 1000)
	rng := mrand.New(mrand.NewSource(42)) //nolint:gosec // deterministic seeded model test

	type modelCkpt struct {
		id      string
		sandbox string
		owner   string
		seq     int64
		chunks  []string
		deleted bool
		cloned  bool
	}
	type modelInFlight struct {
		jobID  string
		owner  string
		chunks []string
		active bool
	}

	owners := []string{"u_m1", "u_m2"}
	sandboxes := map[string]string{"sbx_m1": "u_m1", "sbx_m2": "u_m2"}
	seqMap := map[string]int64{"sbx_m1": 0, "sbx_m2": 0}
	pool := make([]string, 30)
	for i := range pool {
		pool[i] = testID(fmt.Sprintf("model-chunk-%d", i))
	}

	var ckpts []*modelCkpt
	var inflight []*modelInFlight
	storeTruth := map[string]map[string]bool{"u_m1": {}, "u_m2": {}}
	unknownTruth := map[string]map[string]bool{"u_m1": {}, "u_m2": {}}
	ckptCounter := 0
	jobCounter := 0
	unknownCounter := 0

	assertInvariants := func(step int) {
		t.Helper()
		for _, o := range owners {
			protected := make(map[string]bool)
			for _, cp := range ckpts {
				if cp.owner == o && !cp.deleted {
					for _, cid := range cp.chunks {
						protected[cid] = true
					}
				}
			}
			for _, inf := range inflight {
				if inf.owner == o && inf.active {
					for _, cid := range inf.chunks {
						protected[cid] = true
					}
				}
			}
			for cid := range unknownTruth[o] {
				protected[cid] = true
			}
			var ids []string
			for cid := range protected {
				ids = append(ids, cid)
			}
			if len(ids) > 0 {
				missing, err := spy.Check(ctx, o, ids)
				if err != nil {
					t.Fatalf("step %d check failed: %v", step, err)
				}
				if len(missing) > 0 {
					t.Fatalf("step %d INVARIANT VIOLATION: protected chunk(s) missing from BlobStore for %s: %v", step, o, missing)
				}
			}
		}
	}

	for step := range 200 {
		switch rng.Intn(8) {
		case 0, 1: // Start in-flight run + upload chunks
			sbx := "sbx_m1"
			if rng.Intn(2) == 1 {
				sbx = "sbx_m2"
			}
			owner := sandboxes[sbx]
			jobCounter++
			jid := fmt.Sprintf("job_m_%d", jobCounter)
			nowNs := now.UTC().UnixNano()
			_, _ = db.DB().ExecContext(ctx, `INSERT INTO jobs (id, kind, owner_id, sandbox_id, status, created_at, updated_at) VALUES (?, 'checkpoint.create', ?, ?, 'running', ?, ?)`, jid, owner, sbx, nowNs, nowNs)
			nChunks := 1 + rng.Intn(4)
			var chosen []string
			for range nChunks {
				cid := pool[rng.Intn(len(pool))]
				chosen = append(chosen, cid)
				_, _ = db.DB().ExecContext(ctx, `INSERT OR IGNORE INTO inflight_run_chunks (job_id, owner_id, chunk_id, size_bytes, created_at) VALUES (?, ?, ?, 512, ?)`, jid, owner, cid, nowNs)
				insertChunkBlob(t, ctx, db, spy, owner, cid, 512, *now)
				storeTruth[owner][cid] = true
			}
			inflight = append(inflight, &modelInFlight{jobID: jid, owner: owner, chunks: chosen, active: true})

		case 2: // Finish an active in-flight run as committed checkpoint
			var active []*modelInFlight
			for _, inf := range inflight {
				if inf.active {
					active = append(active, inf)
				}
			}
			if len(active) > 0 {
				inf := active[rng.Intn(len(active))]
				sbx := "sbx_m1"
				if inf.owner == "u_m2" {
					sbx = "sbx_m2"
				}
				seqMap[sbx]++
				ckptCounter++
				cid := fmt.Sprintf("ckpt_m_%d", ckptCounter)
				insertCheckpointWithChunks(t, ctx, db, inf.owner, sbx, cid, seqMap[sbx], inf.chunks, 512, *now)
				_, _ = db.DB().ExecContext(ctx, `UPDATE jobs SET status = 'completed' WHERE id = ?`, inf.jobID)
				_, _ = db.DB().ExecContext(ctx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, inf.jobID)
				_, _ = db.DB().ExecContext(ctx, `INSERT INTO owner_gc_state (owner_id, generation, updated_at) VALUES (?, 1, ?) ON CONFLICT(owner_id) DO UPDATE SET generation = generation + 1, updated_at = excluded.updated_at`, inf.owner, now.UTC().UnixNano())
				inf.active = false
				ckpts = append(ckpts, &modelCkpt{id: cid, sandbox: sbx, owner: inf.owner, seq: seqMap[sbx], chunks: inf.chunks})
			}

		case 3: // Fail/abort an active in-flight run (chunks become eligible after grace)
			var active []*modelInFlight
			for _, inf := range inflight {
				if inf.active {
					active = append(active, inf)
				}
			}
			if len(active) > 0 {
				inf := active[rng.Intn(len(active))]
				_, _ = db.DB().ExecContext(ctx, `UPDATE jobs SET status = 'failed' WHERE id = ?`, inf.jobID)
				_, _ = db.DB().ExecContext(ctx, `DELETE FROM inflight_run_chunks WHERE job_id = ?`, inf.jobID)
				inf.active = false
			}

		case 4: // Delete a non-cloned checkpoint
			var live []*modelCkpt
			for _, cp := range ckpts {
				if !cp.deleted && !cp.cloned {
					live = append(live, cp)
				}
			}
			if len(live) > 0 {
				cp := live[rng.Intn(len(live))]
				_, _ = db.DB().ExecContext(ctx, `DELETE FROM chunk_refs WHERE checkpoint_id = ?`, cp.id)
				_, _ = db.DB().ExecContext(ctx, `DELETE FROM checkpoints WHERE id = ?`, cp.id)
				cp.deleted = true
			}

		case 5: // Advance clock by 4..18 hours
			*now = now.Add(time.Duration(4+rng.Intn(15)) * time.Hour)

		case 6: // Run GC (with random dry_run / owner filter / force, never unknown_purge)
			targetOwner := ""
			if rng.Intn(2) == 0 {
				targetOwner = owners[rng.Intn(len(owners))]
			}
			dryRun := rng.Intn(4) == 0
			_, _ = svc.Run(ctx, gc.RunRequest{OwnerID: targetOwner, DryRun: dryRun, Force: true, Actor: "model"})

		case 7: // Inject an unknown-provenance blob directly into BlobStore (no chunks row).
			owner := owners[rng.Intn(len(owners))]
			unknownCounter++
			uid := testID(fmt.Sprintf("model-unknown-%d", unknownCounter))
			payload := make([]byte, 256)
			if err := spy.Put(ctx, owner, uid, bytes.NewReader(payload), int64(len(payload))); err != nil {
				t.Fatalf("inject unknown blob: %v", err)
			}
			unknownTruth[owner][uid] = true
			storeTruth[owner][uid] = true
		}
		assertInvariants(step)
	}

	// Advance well past 7 days: even with Force=true (without UnknownPurge=true), unknown blobs stay safe!
	*now = now.Add(8 * 24 * time.Hour)
	_, _ = svc.Run(ctx, gc.RunRequest{Force: true, Actor: "model"}) // Pass 1 tombstones any newly unreferenced
	*now = now.Add(48 * time.Hour)
	if _, err := svc.Run(ctx, gc.RunRequest{Force: true, Actor: "model"}); err != nil { // Pass 2 sweeps
		t.Fatal(err)
	}
	assertInvariants(999)

	for _, o := range owners {
		stillLive := make(map[string]bool)
		for _, cp := range ckpts {
			if cp.owner == o && !cp.deleted {
				for _, cid := range cp.chunks {
					stillLive[cid] = true
				}
			}
		}
		for _, inf := range inflight {
			if inf.owner == o && inf.active {
				for _, cid := range inf.chunks {
					stillLive[cid] = true
				}
			}
		}
		blobs, _, err := spy.List(ctx, o, "", "")
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range blobs {
			if !stillLive[b] && !unknownTruth[o][b] {
				t.Fatalf("unreferenced blob %s for %s was NOT reclaimed after 2x48h grace", b, o)
			}
		}
		for unk := range unknownTruth[o] {
			var inChunks int
			if qErr := db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM chunks WHERE owner_id = ? AND chunk_id = ?`, o, unk).Scan(&inChunks); qErr != nil || inChunks != 0 {
				t.Fatalf("unknown blob %s for %s was improperly inserted into chunks (%d, err=%v)", unk, o, inChunks, qErr)
			}
		}
	}
}

type fakeImages struct{}

func (fakeImages) Resolve(_ context.Context, rawRef string) (images.Manifest, error) {
	return images.Manifest{
		ID:         "img_gc",
		Name:       "ubuntu-24.04",
		Version:    "1.0.1",
		BaseDigest: "sha256:base_" + rawRef,
		Layers:     []string{"sha256:layer0"},
	}, nil
}

type memSandboxes struct {
	mu  sync.RWMutex
	sbs map[string]*sandbox.Sandbox
	dir string
}

func (m *memSandboxes) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sb, ok := m.sbs[id]
	if !ok {
		return nil, sandbox.ErrNotFound
	}
	cp := *sb
	return &cp, nil
}
func (m *memSandboxes) List(_ context.Context, filter sandbox.ListFilter) ([]*sandbox.Sandbox, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*sandbox.Sandbox
	for _, sb := range m.sbs {
		if filter.OwnerID == "" || sb.OwnerID == filter.OwnerID {
			cp := *sb
			out = append(out, &cp)
		}
	}
	return out, nil
}
func (m *memSandboxes) SandboxDir(id string) (string, error) {
	return filepath.Join(m.dir, id), nil
}

func TestGCConcurrencyWithCheckpoints(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	lfs, err := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lfs.Close() })

	keyPath := filepath.Join(base, "master.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x44}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kp.Close() })

	bus := events.NewBus(db, 512)
	locks := gc.NewOwnerLocks()
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: db, Bus: bus, Workers: 2})
	if err != nil {
		t.Fatal(err)
	}

	sbs := &memSandboxes{sbs: make(map[string]*sandbox.Sandbox), dir: filepath.Join(base, "sandboxes")}
	sbDir := filepath.Join(sbs.dir, "sbx_conc")
	for _, sub := range []string{"upper", "work", "home", "etc", "logs", "rootfs"} {
		_ = os.MkdirAll(filepath.Join(sbDir, sub), 0o755)
	}
	nowNs := time.Now().UTC().UnixNano()
	_, _ = db.DB().ExecContext(ctx, `INSERT INTO owners (id, next_uid, key_version, created_at, updated_at) VALUES ('u_conc', 10000, 1, ?, ?)`, nowNs, nowNs)
	_, _ = db.DB().ExecContext(ctx, `INSERT INTO sandboxes (id, owner_id, name, username, uid, image, toolchains_json, limits_json, idle_policy_json, checkpoint_policy_json, env_json, hooks_json, state, userns_uid_base, proj_id_sys, proj_id_home, ip_addr, keep_alive, last_checkpoint_id, created_at, updated_at) VALUES ('sbx_conc', 'u_conc', 'c', 'alice', 10000, 'ubuntu-24.04@1.0.1', '[]', '{}', '{}', '{"keep_last_auto":10}', '{}', '{}', 'stopped', 0, 10000, 10001, '10.88.0.2', 0, '', ?, ?)`, nowNs, nowNs)
	sbs.sbs["sbx_conc"] = &sandbox.Sandbox{
		ID:               "sbx_conc",
		OwnerID:          "u_conc",
		Name:             "c",
		Username:         "alice",
		UID:              10000,
		Image:            "ubuntu-24.04@1.0.1",
		State:            sandbox.StateStopped,
		CheckpointPolicy: sandbox.CheckpointPolicy{KeepLastAuto: 10},
	}

	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB:          db,
		BlobStore:   lfs,
		Keys:        kp,
		Sandboxes:   sbs,
		Images:      fakeImages{},
		OwnerLocker: locks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ckptSvc.Close() })
	ckptSvc.RegisterJobHandlers(runner)
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)

	now := time.Now().UTC()
	gcSvc, err := gc.NewService(gc.Options{
		DB:                       db,
		BlobStore:                lfs,
		OwnerLocks:               locks,
		Bus:                      bus,
		Grace:                    24 * time.Hour,
		MinReferencedFraction:    0.10,
		MinStoreForFractionBrake: 10,
		Now:                      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 5 {
			buf := make([]byte, 4096)
			_, _ = rand.Read(buf)
			_ = os.WriteFile(filepath.Join(sbDir, "home", fmt.Sprintf("f%d.bin", i)), buf, 0o644)
			j, cErr := ckptSvc.CreateAsync(ctx, "sbx_conc", checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
			if cErr != nil {
				continue
			}
			for {
				cur, _ := runner.Get(ctx, j.ID)
				if cur.Status == jobs.StatusCompleted || cur.Status == jobs.StatusFailed {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 8 {
			_, _ = gcSvc.Run(ctx, gc.RunRequest{OwnerID: "u_conc"})
			time.Sleep(5 * time.Millisecond)
		}
	}()
	wg.Wait()

	// Every committed checkpoint's referenced chunks MUST still exist in LocalFS!
	rows, err := db.DB().QueryContext(ctx, `SELECT DISTINCT chunk_id FROM chunk_refs WHERE owner_id = 'u_conc'`)
	if err != nil {
		t.Fatal(err)
	}
	var allIDs []string
	for rows.Next() {
		var cid string
		_ = rows.Scan(&cid)
		allIDs = append(allIDs, cid)
	}
	_ = rows.Close()
	if len(allIDs) == 0 {
		t.Fatal("expected committed chunks for u_conc")
	}
	missing, err := lfs.Check(ctx, "u_conc", allIDs)
	if err != nil || len(missing) > 0 {
		t.Fatalf("concurrent GC deleted live chunks: missing=%v err=%v", missing, err)
	}
	_ = json.Marshal
}

func TestGCUnknownProvenancePreservedAndExplicitPurge(t *testing.T) {
	ctx := context.Background()
	db, spy, bus, _, svc, now := setupGCEnv(t, 24*time.Hour, 0.10, 10)
	const owner = "u_unk_prov"

	// Seed 10 live referenced chunks so normal sanity ratio passes cleanly without Force.
	liveIDs := make([]string, 10)
	for i := range liveIDs {
		liveIDs[i] = testID(fmt.Sprintf("live-ref-%d", i))
		insertChunkBlob(t, ctx, db, spy, owner, liveIDs[i], 512, *now)
	}
	insertCheckpointWithChunks(t, ctx, db, owner, "sbx_unk", "ckpt_unk", 1, liveIDs, 512, *now)

	// Write 2 unknown-provenance blobs directly to BlobStore (no chunks row).
	unkA := testID("unknown-blob-a")
	unkB := testID("unknown-blob-b")
	if err := spy.Put(ctx, owner, unkA, bytes.NewReader(make([]byte, 1024)), 1024); err != nil {
		t.Fatal(err)
	}
	if err := spy.Put(ctx, owner, unkB, bytes.NewReader(make([]byte, 2048)), 2048); err != nil {
		t.Fatal(err)
	}

	sub, unsub := bus.Subscribe(events.Filter{OwnerID: owner})
	defer unsub()

	// 1. Normal GC observes and reports unknown_blobs (count=2, bytes=3072, sample_ids), never deletes them.
	rep1, err := svc.Run(ctx, gc.RunRequest{OwnerID: owner, Actor: "test"})
	if err != nil {
		t.Fatalf("first GC Run: %v", err)
	}
	if rep1.UnknownBlobs.Count != 2 || rep1.UnknownBlobs.Bytes != 3072 || len(rep1.UnknownBlobs.SampleIDs) != 2 {
		t.Fatalf("unexpected UnknownBlobs report: %+v", rep1.UnknownBlobs)
	}
	if rep1.TotalDeleted != 0 {
		t.Fatalf("expected 0 deletions on unknown blobs, got %d", rep1.TotalDeleted)
	}

	// Verify event carries unknown_blobs payload.
	var sawCompleted bool
	for range 10 {
		select {
		case ev := <-sub:
			if ev.Type == events.EventGCCompleted && strings.Contains(string(ev.Payload), `"unknown_blobs":{"count":2,"bytes":3072`) {
				sawCompleted = true
			}
		default:
		}
	}
	if !sawCompleted {
		t.Fatal("expected gc.completed event to include unknown_blobs summary")
	}

	// 2. Advance past normal 48h grace + run Force=true (without UnknownPurge) -> still never deleted!
	*now = now.Add(72 * time.Hour)
	repForceNoPurge, err := svc.Run(ctx, gc.RunRequest{OwnerID: owner, Force: true, Actor: "test"})
	if err != nil {
		t.Fatalf("GC Force without UnknownPurge: %v", err)
	}
	if repForceNoPurge.TotalDeleted != 0 {
		t.Fatalf("expected 0 deleted even with Force=true when UnknownPurge=false, got %d", repForceNoPurge.TotalDeleted)
	}
	if miss, err := spy.Check(ctx, owner, []string{unkA, unkB}); err != nil || len(miss) != 0 {
		t.Fatalf("unknown blobs were deleted without unknown_purge! missing=%v err=%v", miss, err)
	}

	// 3. UnknownPurge without Force MUST fail cleanly with ErrInvalidRequest.
	if _, err := svc.Run(ctx, gc.RunRequest{OwnerID: owner, UnknownPurge: true, Force: false}); !errors.Is(err, gc.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for unknown_purge without force, got %v", err)
	}

	// 4. At age < 7 days (total +6d since first observation): UnknownPurge + Force MUST NOT delete!
	*now = now.Add(3 * 24 * time.Hour) // total elapsed = 6 days (< 7d)
	repYoung, err := svc.Run(ctx, gc.RunRequest{OwnerID: owner, Force: true, UnknownPurge: true, Actor: "test"})
	if err != nil {
		t.Fatalf("GC UnknownPurge <7d: %v", err)
	}
	if repYoung.TotalDeleted != 0 {
		t.Fatalf("expected 0 deletions before 7d unknown age, got %d", repYoung.TotalDeleted)
	}

	// 5. Advance past 7d: DryRun reports both; then actual UnknownPurge + Force deletes both and writes audit row.
	*now = now.Add(25 * time.Hour) // total elapsed = 7d + 1h (>= 7d)
	repDry, err := svc.Run(ctx, gc.RunRequest{OwnerID: owner, DryRun: true, Force: true, UnknownPurge: true, Actor: "test"})
	if err != nil {
		t.Fatalf("GC UnknownPurge dry run: %v", err)
	}
	if repDry.TotalWouldDelete != 2 || repDry.TotalWouldFree != 3072 {
		t.Fatalf("unexpected dry run would_delete=%d would_free=%d", repDry.TotalWouldDelete, repDry.TotalWouldFree)
	}

	repPurge, err := svc.Run(ctx, gc.RunRequest{OwnerID: owner, Force: true, UnknownPurge: true, Actor: "admin"})
	if err != nil {
		t.Fatalf("GC UnknownPurge >=7d: %v", err)
	}
	if repPurge.TotalDeleted != 2 || repPurge.TotalFreedBytes != 3072 {
		t.Fatalf("expected 2 unknown blobs (3072B) deleted, got %d (%dB)", repPurge.TotalDeleted, repPurge.TotalFreedBytes)
	}
	if miss, err := spy.Check(ctx, owner, []string{unkA, unkB}); err != nil || len(miss) != 2 {
		t.Fatalf("expected both unknown blobs deleted from store, missing=%v err=%v", miss, err)
	}
	if missLive, err := spy.Check(ctx, owner, liveIDs); err != nil || len(missLive) != 0 {
		t.Fatalf("live chunks accidentally deleted during unknown purge: %v", missLive)
	}

	var auditCnt int
	if err := db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE owner_id = ? AND action = 'gc.purge_unknown' AND actor = 'admin'`, owner).Scan(&auditCnt); err != nil || auditCnt != 1 {
		t.Fatalf("expected 1 gc.purge_unknown audit row, got %d err=%v", auditCnt, err)
	}
}
