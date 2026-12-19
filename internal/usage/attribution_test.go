package usage

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

type attrSandboxLookup struct {
	byID map[string]*sandbox.Sandbox
}

func (a *attrSandboxLookup) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	sb, ok := a.byID[id]
	if !ok {
		return nil, sandbox.ErrNotFound
	}
	return sb, nil
}

func (a *attrSandboxLookup) List(_ context.Context, filter sandbox.ListFilter) ([]*sandbox.Sandbox, error) {
	var out []*sandbox.Sandbox
	for _, sb := range a.byID {
		if filter.OwnerID != "" && sb.OwnerID != filter.OwnerID {
			continue
		}
		out = append(out, sb)
	}
	return out, nil
}

type attrQuota struct{ u map[string]*quota.Usage }

func (a *attrQuota) Usage(_ context.Context, id string) (*quota.Usage, error) { return a.u[id], nil }

func TestUnifiedUsageDedupeColdAndPct(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "u.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = db.Close() }()

	sb1 := &sandbox.Sandbox{ID: "sbx_u000000000000000000001", OwnerID: "owner-u", State: sandbox.StateRunning, Limits: sandbox.Limits{DiskMB: 100}}
	sb2 := &sandbox.Sandbox{ID: "sbx_u000000000000000000002", OwnerID: "owner-u", State: sandbox.StateRunning, Limits: sandbox.Limits{DiskMB: 100}}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for i, sb := range []*sandbox.Sandbox{sb1, sb2} {
		if _, err := db.DB().ExecContext(ctx,
			`INSERT INTO sandboxes (id, owner_id, name, username, uid, image, limits_json, idle_policy_json, state, created_at, updated_at) VALUES (?, ?, ?, 'alice', ?, 'ubuntu-24.04@1.0.1', '{}', '{}', ?, ?, ?)`,
			sb.ID, sb.OwnerID, sb.ID, 10000+i, string(sb.State), now, now,
		); err != nil {
			t.Fatalf("insert sandbox: %v", err)
		}
		cpID := "cp_" + sb.ID
		if _, err := db.DB().ExecContext(ctx,
			`INSERT INTO checkpoints (id, sandbox_id, owner_id, seq, scope, kind, manifest_blob_id, manifest_sha256, status, created_at) VALUES (?, ?, ?, 1, 'system', 'manual', 'mb', 'ms', 'completed', ?)`,
			cpID, sb.ID, sb.OwnerID, now,
		); err != nil {
			t.Fatalf("insert checkpoint: %v", err)
		}
	}
	// Shared chunk counted once at owner level, attributed to both sandboxes individually.
	if _, err := db.DB().ExecContext(ctx, `INSERT INTO chunks (owner_id, chunk_id, size_bytes, first_seen_at, last_seen_at) VALUES ('owner-u', 'chk_shared', 1000, ?, ?)`, now, now); err != nil {
		t.Fatalf("insert shared chunk: %v", err)
	}
	if _, err := db.DB().ExecContext(ctx, `INSERT INTO chunks (owner_id, chunk_id, size_bytes, first_seen_at, last_seen_at) VALUES ('owner-u', 'chk_only1', 500, ?, ?)`, now, now); err != nil {
		t.Fatalf("insert unique chunk: %v", err)
	}
	for _, row := range [][3]any{
		{"owner-u", "chk_shared", "cp_" + sb1.ID},
		{"owner-u", "chk_only1", "cp_" + sb1.ID},
		{"owner-u", "chk_shared", "cp_" + sb2.ID},
	} {
		if _, err := db.DB().ExecContext(ctx, `INSERT INTO chunk_refs (owner_id, chunk_id, checkpoint_id, size_bytes, created_at) VALUES (?, ?, ?, 0, ?)`, row[0], row[1], row[2], now); err != nil {
			t.Fatalf("insert chunk_ref: %v", err)
		}
	}

	svc, err := NewService(Options{
		DB:        db,
		Sandboxes: &attrSandboxLookup{byID: map[string]*sandbox.Sandbox{sb1.ID: sb1, sb2.ID: sb2}},
		Quota: &attrQuota{u: map[string]*quota.Usage{
			sb1.ID: {HomeBytes: 25 * 1024 * 1024, SystemDiffBytes: 25 * 1024 * 1024, TotalBytes: 50 * 1024 * 1024},
			sb2.ID: {HomeBytes: 10 * 1024 * 1024, SystemDiffBytes: 10 * 1024 * 1024, TotalBytes: 20 * 1024 * 1024},
		}},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	u1, err := svc.Sandbox(ctx, sb1.ID)
	if err != nil {
		t.Fatalf("Sandbox(sb1): %v", err)
	}
	if u1.CheckpointsUniqueByte != 1500 || u1.DiskUsagePct != 50 {
		t.Fatalf("unexpected sb1 usage: %+v", u1)
	}

	// Owner total counts shared chunk ONCE (1000 + 500 = 1500, NOT 2500).
	ou, err := svc.Owner(ctx, "owner-u")
	if err != nil {
		t.Fatalf("Owner: %v", err)
	}
	if ou.CheckpointsUniqueBytes != 1500 || len(ou.Sandboxes) != 2 || ou.DiskLimitBytes != 200*1024*1024 {
		t.Fatalf("unexpected owner usage: %+v", ou)
	}

	// Cold sandbox retains last known disk values.
	sb1.State = sandbox.StateCold
	u1Cold, err := svc.Sandbox(ctx, sb1.ID)
	if err != nil {
		t.Fatalf("Sandbox(sb1 cold): %v", err)
	}
	if u1Cold.HomeBytes != 25*1024*1024 || u1Cold.State != "cold" {
		t.Fatalf("expected cached cold usage, got %+v", u1Cold)
	}
}
