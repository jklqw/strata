package usage_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/usage"
)

type fakeSandboxLookup struct {
	sbs []*sandbox.Sandbox
}

func (f *fakeSandboxLookup) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	for _, s := range f.sbs {
		if s.ID == id {
			cp := *s
			return &cp, nil
		}
	}
	return nil, sandbox.ErrNotFound
}

func (f *fakeSandboxLookup) List(_ context.Context, filter sandbox.ListFilter) ([]*sandbox.Sandbox, error) {
	var out []*sandbox.Sandbox
	for _, s := range f.sbs {
		if filter.OwnerID == "" || s.OwnerID == filter.OwnerID {
			cp := *s
			out = append(out, &cp)
		}
	}
	return out, nil
}

type fakeQuotaReader struct {
	byID map[string]*quota.Usage
}

func (f *fakeQuotaReader) Usage(_ context.Context, sandboxID string) (*quota.Usage, error) {
	if u, ok := f.byID[sandboxID]; ok {
		return u, nil
	}
	return &quota.Usage{}, nil
}

func idFor(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestUsageUniqueChunksAndDriftDetection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	base := t.TempDir()

	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	lfs, err := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lfs.Close() }()

	bus := events.NewBus(db, 128)
	sbs := &fakeSandboxLookup{
		sbs: []*sandbox.Sandbox{
			{
				ID:      "sbx_u1",
				OwnerID: "u_usage",
				Limits:  sandbox.Limits{DiskMB: 512},
				State:   sandbox.StateStopped,
			},
		},
	}
	qr := &fakeQuotaReader{
		byID: map[string]*quota.Usage{
			"sbx_u1": {HomeBytes: 2048, SystemDiffBytes: 4096, TotalBytes: 6144},
		},
	}

	svc, err := usage.NewService(usage.Options{
		DB:                  db,
		BlobStore:           lfs,
		Sandboxes:           sbs,
		Quota:               qr,
		Bus:                 bus,
		DriftThresholdBytes: 100,
		DriftThresholdPct:   0.05,
	})
	if err != nil {
		t.Fatal(err)
	}

	nowNs := time.Now().UTC().UnixNano()
	shared := idFor("shared")
	only1 := idFor("only1")
	only2 := idFor("only2")
	unref := idFor("unref")
	for _, item := range []struct {
		id string
		sz int
	}{
		{shared, 1000},
		{only1, 500},
		{only2, 700},
		{unref, 300},
	} {
		_ = lfs.Put(ctx, "u_usage", item.id, bytes.NewReader(bytes.Repeat([]byte{1}, item.sz)), int64(item.sz))
		_, _ = db.DB().ExecContext(ctx, `INSERT INTO chunks (owner_id, chunk_id, size_bytes, first_seen_at, last_seen_at) VALUES ('u_usage', ?, ?, ?, ?)`, item.id, item.sz, nowNs, nowNs)
	}
	_, _ = db.DB().ExecContext(ctx, `INSERT INTO checkpoints (id, sandbox_id, owner_id, seq, scope, manifest_blob_id, manifest_sha256, status, created_at) VALUES ('cp1', 'sbx_u1', 'u_usage', 1, 'home', ?, ?, 'completed', ?)`, shared, shared, nowNs)
	_, _ = db.DB().ExecContext(ctx, `INSERT INTO checkpoints (id, sandbox_id, owner_id, seq, scope, manifest_blob_id, manifest_sha256, status, created_at) VALUES ('cp2', 'sbx_u1', 'u_usage', 2, 'home', ?, ?, 'completed', ?)`, shared, shared, nowNs)
	_, _ = db.DB().ExecContext(ctx, `INSERT INTO chunk_refs (owner_id, chunk_id, checkpoint_id, size_bytes, created_at) VALUES ('u_usage', ?, 'cp1', 1000, ?), ('u_usage', ?, 'cp1', 500, ?), ('u_usage', ?, 'cp2', 1000, ?), ('u_usage', ?, 'cp2', 700, ?)`,
		shared, nowNs, only1, nowNs, shared, nowNs, only2, nowNs)

	// Sandbox usage: shared(1000) + only1(500) + only2(700) = 2200 unique bytes!
	su, err := svc.Sandbox(ctx, "sbx_u1")
	if err != nil {
		t.Fatal(err)
	}
	if su.CheckpointsUniqueByte != 2200 || su.HomeBytes != 2048 || su.SystemDiffBytes != 4096 || !su.SharedBaseExcluded {
		t.Fatalf("unexpected sandbox usage: %+v", su)
	}

	// Owner usage without drift: tracked = 2500, blobstore = 2500.
	ou, err := svc.Owner(ctx, "u_usage")
	if err != nil {
		t.Fatal(err)
	}
	if ou.CheckpointsUniqueBytes != 2200 || ou.CheckpointsUnreferencedBytes != 300 || ou.DriftDetected {
		t.Fatalf("unexpected owner usage without drift: %+v", ou)
	}

	// Inject stray blob directly into BlobStore -> drift detected & event emitted!
	stray := idFor("stray-orphan-blob")
	_ = lfs.Put(ctx, "u_usage", stray, bytes.NewReader(bytes.Repeat([]byte{2}, 2000)), 2000)
	ouDrift, err := svc.Owner(ctx, "u_usage")
	if err != nil {
		t.Fatal(err)
	}
	if !ouDrift.DriftDetected || ouDrift.DriftBytes != 2000 {
		t.Fatalf("expected drift detected (2000 bytes), got %+v", ouDrift)
	}
	var driftEvents int
	_ = db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM events WHERE owner_id = 'u_usage' AND type = ?`, events.EventUsageDriftDetected).Scan(&driftEvents)
	if driftEvents != 1 {
		t.Fatalf("expected 1 usage.drift_detected event, got %d", driftEvents)
	}
}
