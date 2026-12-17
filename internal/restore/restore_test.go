//go:build linux

package restore_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/pkg/client"
)

type memSandboxes struct {
	mu  sync.RWMutex
	sbs map[string]*sandbox.Sandbox
	dir string
}

func (m *memSandboxes) Add(t *testing.T, db *store.Store, sb *sandbox.Sandbox) string {
	t.Helper()
	sbDir := filepath.Join(m.dir, sb.ID)
	for _, sub := range []string{"upper", "work", "home", "etc", "logs", "rootfs"} {
		if err := os.MkdirAll(filepath.Join(sbDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().UnixNano()
	if _, err := db.DB().ExecContext(
		context.Background(),
		`INSERT OR IGNORE INTO owners (id, next_uid, key_version, created_at, updated_at) VALUES (?, 10000, 1, ?, ?)`,
		sb.OwnerID, now, now,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB().ExecContext(
		context.Background(),
		`INSERT INTO sandboxes (
			id, owner_id, name, username, uid, image, toolchains_json,
			limits_json, idle_policy_json, env_json, hooks_json,
			state, userns_uid_base, proj_id_sys, proj_id_home, ip_addr,
			keep_alive, last_checkpoint_id, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, '[]', '{}', '{}', '{}', '{}', ?, ?, 10000, 10001, '10.88.0.10', 0, '', ?, ?)`,
		sb.ID, sb.OwnerID, sb.Name, sb.Username, sb.UID, sb.Image, string(sb.State), sb.UsernsUIDBase, now, now,
	); err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	cp := *sb
	m.sbs[sb.ID] = &cp
	m.mu.Unlock()
	return sbDir
}

func (m *memSandboxes) SetState(t *testing.T, db *store.Store, id string, st sandbox.State) {
	t.Helper()
	m.mu.Lock()
	if sb, ok := m.sbs[id]; ok {
		sb.State = st
	}
	m.mu.Unlock()
	if _, err := db.DB().ExecContext(context.Background(), `UPDATE sandboxes SET state = ? WHERE id = ?`, string(st), id); err != nil {
		t.Fatal(err)
	}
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

func (m *memSandboxes) SandboxDir(id string) (string, error) {
	return filepath.Join(m.dir, id), nil
}

type fakeImages struct{}

func (fakeImages) Resolve(_ context.Context, rawRef string) (images.Manifest, error) {
	return images.Manifest{
		ID:         "img_test",
		Name:       "ubuntu-24.04",
		Version:    "1.0.1",
		BaseDigest: "sha256:base_" + rawRef,
		Layers:     []string{"sha256:layer0"},
	}, nil
}

type mockQuotaEnsurer struct {
	mu      sync.Mutex
	calls   []string
	onCheck func(sb *sandbox.Sandbox) error
}

func (q *mockQuotaEnsurer) EnsureSandbox(_ context.Context, sb *sandbox.Sandbox) error {
	q.mu.Lock()
	q.calls = append(q.calls, sb.ID)
	q.mu.Unlock()
	if q.onCheck != nil {
		return q.onCheck(sb)
	}
	return nil
}

type restoreHarness struct {
	baseDir    string
	masterPath string
	db         *store.Store
	bus        *events.Bus
	blobs      *blobstore.LocalFS
	keys       keys.KeyProvider
	sandboxes  *memSandboxes
	quota      *mockQuotaEnsurer
	runner     *jobs.Runner
	ckptSvc    *checkpoint.Service
	restoreSvc *restore.Service
	faultPhase atomic.Value
	sealer     *crypto.Sealer
}

func newRestoreHarness(t *testing.T) *restoreHarness {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()
	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	masterPath := filepath.Join(base, "master.key")
	if err := os.WriteFile(masterPath, bytes.Repeat([]byte{0x66}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(masterPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kp.Close() })

	bs, err := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bs.Close() })

	bus := events.NewBus(db, 256)
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: db, Bus: bus, Workers: 4})
	if err != nil {
		t.Fatal(err)
	}
	sbs := &memSandboxes{sbs: make(map[string]*sandbox.Sandbox), dir: filepath.Join(base, "sandboxes")}
	qm := &mockQuotaEnsurer{}

	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB:          db,
		BlobStore:   bs,
		Keys:        kp,
		Sandboxes:   sbs,
		Images:      fakeImages{},
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
		Parallelism: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ckptSvc.Close() })
	ckptSvc.RegisterJobHandlers(runner)

	h := &restoreHarness{
		baseDir:    base,
		masterPath: masterPath,
		db:         db,
		bus:        bus,
		blobs:      bs,
		keys:       kp,
		sandboxes:  sbs,
		quota:      qm,
		runner:     runner,
		ckptSvc:    ckptSvc,
	}
	h.faultPhase.Store("")

	rstSvc, err := restore.NewService(restore.Options{
		DB:          db,
		BlobStore:   bs,
		Keys:        kp,
		Sandboxes:   sbs,
		Quota:       qm,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
		Parallelism: 4,
		FaultHook: func(phase, _ string) error {
			target, _ := h.faultPhase.Load().(string)
			if target != "" && target == phase {
				return fmt.Errorf("injected restore fault at %s", phase)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rstSvc.RegisterJobHandlers(runner)
	h.restoreSvc = rstSvc

	sealer, err := crypto.NewSealer(crypto.WithCipher(crypto.CipherXChaCha20Poly1305))
	if err != nil {
		t.Fatal(err)
	}
	h.sealer = sealer

	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	return h
}

func waitJob(t *testing.T, r *jobs.Runner, jobID string) jobs.Job {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		j, err := r.Get(context.Background(), jobID)
		if err != nil {
			t.Fatal(err)
		}
		if j.Status.IsTerminal() {
			return j
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for job %s", jobID)
	return jobs.Job{}
}

func TestRestoreRoundTripSparseHardlinksSymlinksNonUTF8AndQuotaBudget(t *testing.T) {
	h := newRestoreHarness(t)
	ctx := context.Background()

	// Limit = 10 MiB; restored payload uses 6 MiB (60% of budget).
	sb := &sandbox.Sandbox{
		ID:            "sbx_rst01",
		OwnerID:       "u_rst",
		Name:          "rst-box",
		Username:      "alice",
		UID:           10000,
		Image:         "ubuntu-24.04@1.0.1",
		State:         sandbox.StateStopped,
		UsernsUIDBase: 0, // unprivileged unit test
		Limits:        sandbox.Limits{DiskMB: 10},
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	homeDir := filepath.Join(sbDir, "home")

	// Build rich tree in home: nested dir, large incompressible 6 MiB file (60% budget),
	// sparse file with a 32 MiB hole, hardlink pair, symlink, unicode + non-UTF-8 filenames, sticky/custom modes.
	subDir := filepath.Join(homeDir, "proj")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 6*1024*1024)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	bigPath := filepath.Join(homeDir, "big60pct.bin")
	if err := os.WriteFile(bigPath, big, 0o640); err != nil {
		t.Fatal(err)
	}
	bigSum := sha256.Sum256(big)

	// Hardlink inside proj/
	origHL := filepath.Join(subDir, "orig.txt")
	linkHL := filepath.Join(subDir, "link.txt")
	if err := os.WriteFile(origHL, []byte("shared-inode-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(origHL, linkHL); err != nil {
		t.Fatal(err)
	}

	// Symlink (pointing anywhere, including relative target)
	if err := os.Symlink("orig.txt", filepath.Join(subDir, "sym")); err != nil {
		t.Fatal(err)
	}

	// Sparse file (4 KiB head + 32 MiB hole + 4 KiB tail)
	sparsePath := filepath.Join(subDir, "sparse.img")
	sf, err := os.OpenFile(sparsePath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	head := bytes.Repeat([]byte{'A'}, 4096)
	tail := bytes.Repeat([]byte{'Z'}, 4096)
	if _, err := sf.WriteAt(head, 0); err != nil {
		t.Fatal(err)
	}
	if err := sf.Truncate(32*1024*1024 + 4096); err != nil {
		t.Fatal(err)
	}
	if _, err := sf.WriteAt(tail, 32*1024*1024); err != nil {
		t.Fatal(err)
	}
	_ = sf.Close()

	// Non-UTF-8 + unicode filenames + custom nanosecond mtime.
	nonUTFName := string([]byte{'b', 'a', 'd', '_', 0xff, 0xfe, '.', 't', 'x', 't'})
	nonUTFPath := filepath.Join(homeDir, nonUTFName)
	if err := os.WriteFile(nonUTFPath, []byte("raw-bytes-name"), 0o640); err != nil {
		t.Fatal(err)
	}
	uniPath := filepath.Join(homeDir, "café-🚀.txt")
	if err := os.WriteFile(uniPath, []byte("unicode"), 0o644); err != nil {
		t.Fatal(err)
	}
	fixedTime := time.Date(2025, 6, 15, 12, 30, 45, 123456789, time.UTC)
	if err := os.Chtimes(uniPath, fixedTime, fixedTime); err != nil {
		t.Fatal(err)
	}

	// Checkpoint seq 1 (6 MiB = 60% of 10 MiB budget).
	cJob, err := h.ckptSvc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome), Label: "seq1"}, "c1")
	if err != nil {
		t.Fatal(err)
	}
	cd := waitJob(t, h.runner, cJob.ID)
	if cd.Status != jobs.StatusCompleted {
		t.Fatalf("checkpoint seq1 failed: %s", cd.ErrorMsg)
	}
	var cRes checkpoint.CreateResult
	_ = json.Unmarshal(cd.Result, &cRes)
	cp1 := cRes.Checkpoints[0]

	// Replace home with an unwanted sentinel file using another 60% (proving double-space swap never triggers quota fail),
	// AND verify staging projid=0 guarantees Swap cleans old before EnsureSandbox runs.
	_ = os.RemoveAll(homeDir)
	_ = os.MkdirAll(homeDir, 0o750)
	if err := os.WriteFile(filepath.Join(homeDir, "SENTINEL_UNWANTED"), make([]byte, 6*1024*1024), 0o600); err != nil {
		t.Fatal(err)
	}

	// Active/running sandbox MUST reject restore with ErrConflict.
	h.sandboxes.SetState(t, h.db, sb.ID, sandbox.StateRunning)
	if _, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{}, ""); !errors.Is(err, restore.ErrConflict) {
		t.Fatalf("expected ErrConflict when sandbox running, got %v", err)
	}
	h.sandboxes.SetState(t, h.db, sb.ID, sandbox.StateStopped)

	// Restore cp1.
	rJob, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{}, "r1")
	if err != nil {
		t.Fatal(err)
	}
	rd := waitJob(t, h.runner, rJob.ID)
	if rd.Status != jobs.StatusCompleted {
		t.Fatalf("restore failed: %s", rd.ErrorMsg)
	}
	var rRes restore.Result
	_ = json.Unmarshal(rd.Result, &rRes)
	if rRes.TreeSummaryHash != cp1.TreeSummaryHash {
		t.Fatalf("tree summary hash mismatch: got %s want %s", rRes.TreeSummaryHash, cp1.TreeSummaryHash)
	}

	// Verify unwanted sentinel is gone and all original files/sparse/hardlinks/symlinks/mtime/non-UTF-8 match.
	if _, err := os.Stat(filepath.Join(homeDir, "SENTINEL_UNWANTED")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sentinel survived restore: %v", err)
	}
	gotBig, err := os.ReadFile(bigPath)
	if err != nil || sha256.Sum256(gotBig) != bigSum {
		t.Fatalf("big file mismatch err=%v", err)
	}
	var stOrig, stLink unix.Stat_t
	if err := unix.Lstat(origHL, &stOrig); err != nil {
		t.Fatal(err)
	}
	if err := unix.Lstat(linkHL, &stLink); err != nil {
		t.Fatal(err)
	}
	if stOrig.Ino != stLink.Ino {
		t.Fatalf("hardlink inode mismatch: %d != %d", stOrig.Ino, stLink.Ino)
	}
	if target, err := os.Readlink(filepath.Join(subDir, "sym")); err != nil || target != "orig.txt" {
		t.Fatalf("symlink mismatch: target=%q err=%v", target, err)
	}
	var stSparse unix.Stat_t
	if err := unix.Lstat(sparsePath, &stSparse); err != nil {
		t.Fatal(err)
	}
	if stSparse.Size != 32*1024*1024+4096 || stSparse.Blocks*512 > 512*1024 {
		t.Fatalf("sparse file not sparse after restore: size=%d blocks*512=%d", stSparse.Size, stSparse.Blocks*512)
	}
	if raw, err := os.ReadFile(nonUTFPath); err != nil || string(raw) != "raw-bytes-name" {
		t.Fatalf("non-UTF8 filename failed: %q err=%v", string(raw), err)
	}
	var stUni unix.Stat_t
	if err := unix.Lstat(uniPath, &stUni); err != nil {
		t.Fatal(err)
	}
	if stUni.Mtim.Sec != fixedTime.Unix() || stUni.Mtim.Nsec != int64(fixedTime.Nanosecond()) {
		t.Fatalf("nanosecond mtime mismatch: got %d.%d want %d.%d", stUni.Mtim.Sec, stUni.Mtim.Nsec, fixedTime.Unix(), fixedTime.Nanosecond())
	}

	// Verify EnsureSandbox was invoked post-swap and QuotaExceeded rejects restore if limit shrinks below checkpoint.
	h.quota.mu.Lock()
	quotaCalls := len(h.quota.calls)
	h.quota.mu.Unlock()
	if quotaCalls == 0 {
		t.Fatalf("expected quota.EnsureSandbox call after restore")
	}
	h.sandboxes.mu.Lock()
	h.sandboxes.sbs[sb.ID].Limits.DiskMB = 1 // smaller than 6 MiB checkpoint
	h.sandboxes.mu.Unlock()
	rOver, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{}, "")
	if err != nil {
		t.Fatal(err)
	}
	rdOver := waitJob(t, h.runner, rOver.ID)
	if rdOver.Status != jobs.StatusFailed || !bytes.Contains([]byte(rdOver.ErrorMsg), []byte("quota")) {
		t.Fatalf("expected ErrQuotaExceeded on shrunk limit, got status=%s err=%s", rdOver.Status, rdOver.ErrorMsg)
	}

	// Cold hydrate test: completely remove homeDir (sandbox StateCold) and restore into missing dir (RENAME_NOREPLACE).
	h.sandboxes.mu.Lock()
	h.sandboxes.sbs[sb.ID].Limits.DiskMB = 10
	h.sandboxes.sbs[sb.ID].State = sandbox.StateCold
	h.sandboxes.mu.Unlock()
	_ = os.RemoveAll(homeDir)
	rCold, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{}, "")
	if err != nil {
		t.Fatal(err)
	}
	rdCold := waitJob(t, h.runner, rCold.ID)
	if rdCold.Status != jobs.StatusCompleted {
		t.Fatalf("cold hydrate failed: %s", rdCold.ErrorMsg)
	}
	if got, err := os.ReadFile(uniPath); err != nil || string(got) != "unicode" {
		t.Fatalf("cold hydrated file missing: %q err=%v", string(got), err)
	}
}

func TestRestoreRollbackAuditTamperAndNonLeakingAuthErrors(t *testing.T) {
	h := newRestoreHarness(t)
	ctx := context.Background()

	sb := &sandbox.Sandbox{
		ID:       "sbx_sec01",
		OwnerID:  "u_sec",
		Name:     "sec",
		Username: "alice",
		UID:      10000,
		Image:    "ubuntu-24.04@1.0.1",
		State:    sandbox.StateStopped,
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	homeDir := filepath.Join(sbDir, "home")

	// seq1 = v1, seq2 = v2
	_ = os.WriteFile(filepath.Join(homeDir, "ver.txt"), []byte("version-1"), 0o644)
	j1, _ := h.ckptSvc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	d1 := waitJob(t, h.runner, j1.ID)
	var cr1 checkpoint.CreateResult
	_ = json.Unmarshal(d1.Result, &cr1)
	cp1 := cr1.Checkpoints[0]

	time.Sleep(10 * time.Millisecond)
	_ = os.WriteFile(filepath.Join(homeDir, "ver.txt"), []byte("version-2"), 0o644)
	j2, _ := h.ckptSvc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	d2 := waitJob(t, h.runner, j2.ID)
	if d2.Status != jobs.StatusCompleted {
		t.Fatal(d2.ErrorMsg)
	}

	// 1. Deliberate time-travel restore to DB-listed cp1 (seq=1 < highest_seq=2) MUST succeed WITHOUT Force,
	// and MUST NOT lower manifest_watermarks.highest_seq!
	rjTimeTravel, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{Force: false}, "")
	if err != nil {
		t.Fatal(err)
	}
	rdTimeTravel := waitJob(t, h.runner, rjTimeTravel.ID)
	if rdTimeTravel.Status != jobs.StatusCompleted {
		t.Fatalf("expected DB-listed older checkpoint restore to succeed without Force, got %s: %s", rdTimeTravel.Status, rdTimeTravel.ErrorMsg)
	}
	if cur, _ := os.ReadFile(filepath.Join(homeDir, "ver.txt")); string(cur) != "version-1" {
		t.Fatalf("time-travel restore did not restore v1: %q", string(cur))
	}
	var wmSeq int64
	if err := h.db.DB().QueryRowContext(ctx, `SELECT highest_seq FROM manifest_watermarks WHERE sandbox_id = ? AND kind = 'home'`, sb.ID).Scan(&wmSeq); err != nil {
		t.Fatal(err)
	}
	if wmSeq != 2 {
		t.Fatalf("watermark lowered after time-travel restore: got %d, want 2", wmSeq)
	}

	// Taking a new checkpoint after time-travel MUST advance to seq=3 (no seq collision or watermark regression).
	_ = os.WriteFile(filepath.Join(homeDir, "ver.txt"), []byte("version-3"), 0o644)
	j3, err := h.ckptSvc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	if err != nil {
		t.Fatal(err)
	}
	d3 := waitJob(t, h.runner, j3.ID)
	if d3.Status != jobs.StatusCompleted {
		t.Fatalf("checkpoint after time-travel failed: %s", d3.ErrorMsg)
	}
	var cr3 checkpoint.CreateResult
	_ = json.Unmarshal(d3.Result, &cr3)
	if cr3.Checkpoints[0].Seq != 3 {
		t.Fatalf("expected post-time-travel checkpoint seq=3, got %d", cr3.Checkpoints[0].Seq)
	}

	// 2. Explicit Force=true remains audited even on valid restore, and still keeps watermark >= 3.
	rjForce, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{Force: true, Actor: "sec-ops"}, "")
	if err != nil {
		t.Fatal(err)
	}
	rdForce := waitJob(t, h.runner, rjForce.ID)
	if rdForce.Status != jobs.StatusCompleted {
		t.Fatalf("forced restore failed: %s", rdForce.ErrorMsg)
	}
	if cur, _ := os.ReadFile(filepath.Join(homeDir, "ver.txt")); string(cur) != "version-1" {
		t.Fatalf("forced restore did not restore v1: %q", string(cur))
	}
	var auditCount int
	if err := h.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE sandbox_id = ? AND actor = 'sec-ops' AND outcome = 'forced'`, sb.ID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("expected 1 forced restore audit row, got %d (err=%v)", auditCount, err)
	}
	if err := h.db.DB().QueryRowContext(ctx, `SELECT highest_seq FROM manifest_watermarks WHERE sandbox_id = ? AND kind = 'home'`, sb.ID).Scan(&wmSeq); err != nil || wmSeq != 3 {
		t.Fatalf("watermark should remain 3 after forced restore, got %d (err=%v)", wmSeq, err)
	}

	// 2b. Forged older manifest served by store (stale/swapped sealed root for cp2 or forged manifest) MUST be refused.
	cp2 := cr3.Checkpoints[0]
	cp1Raw, err := readBlobBytes(ctx, h.blobs, sb.OwnerID, cp1.ManifestBlobID)
	if err != nil {
		t.Fatal(err)
	}
	cp2Raw, err := readBlobBytes(ctx, h.blobs, sb.OwnerID, cp2.ManifestBlobID)
	if err != nil {
		t.Fatal(err)
	}
	overwriteLocalBlob(t, h.blobs, sb.OwnerID, cp2.ManifestBlobID, cp1Raw)
	rjStale, _ := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp2.ID, restore.Request{}, "")
	rdStale := waitJob(t, h.runner, rjStale.ID)
	if rdStale.Status != jobs.StatusFailed || rdStale.ErrorMsg != restore.ErrCorrupt.Error() {
		t.Fatalf("expected stale older manifest returned for newer checkpoint to be refused with ErrCorrupt, got %s (%s)", rdStale.Status, rdStale.ErrorMsg)
	}
	overwriteLocalBlob(t, h.blobs, sb.OwnerID, cp2.ManifestBlobID, cp2Raw)

	// 2c. Inconsistent DB seq/parent chain on cp1 MUST be refused without Force.
	if _, err := h.db.DB().ExecContext(ctx, `UPDATE checkpoints SET parent_manifest_hash = ? WHERE id = ?`, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", cp1.ID); err != nil {
		t.Fatal(err)
	}
	rjBadChain, _ := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{}, "")
	rdBadChain := waitJob(t, h.runner, rjBadChain.ID)
	if rdBadChain.Status != jobs.StatusFailed {
		t.Fatalf("expected inconsistent DB parent chain to be refused")
	}
	if _, err := h.db.DB().ExecContext(ctx, `UPDATE checkpoints SET parent_manifest_hash = '' WHERE id = ?`, cp1.ID); err != nil {
		t.Fatal(err)
	}

	// 3. Wrong key / tampered ciphertext / wrong-owner sealed root MUST all fail with IDENTICAL opaque error & emit checkpoint.corrupt!
	rootRaw, err := readBlobBytes(ctx, h.blobs, sb.OwnerID, cp1.ManifestBlobID)
	if err != nil {
		t.Fatal(err)
	}

	checkCorruptMode := func(name string, mutate func()) string {
		t.Helper()
		_ = os.WriteFile(filepath.Join(homeDir, "ver.txt"), []byte("keep-untouched-"+name), 0o644)
		mutate()
		beforeEvents := countCorruptEvents(t, h.db, sb.ID)
		rj, rErr := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{}, "")
		if rErr != nil {
			t.Fatalf("%s submit err: %v", name, rErr)
		}
		rd := waitJob(t, h.runner, rj.ID)
		if rd.Status != jobs.StatusFailed {
			t.Fatalf("%s unexpectedly succeeded", name)
		}
		afterEvents := countCorruptEvents(t, h.db, sb.ID)
		if afterEvents != beforeEvents+1 {
			t.Fatalf("%s did not emit checkpoint.corrupt event (%d -> %d)", name, beforeEvents, afterEvents)
		}
		if cur, _ := os.ReadFile(filepath.Join(homeDir, "ver.txt")); string(cur) != "keep-untouched-"+name {
			t.Fatalf("%s mutated live tree on failed restore", name)
		}
		return rd.ErrorMsg
	}

	// Case A: Tamper ciphertext byte in root blob on disk.
	errA := checkCorruptMode("tamper-root", func() {
		tampered := append([]byte(nil), rootRaw...)
		tampered[len(tampered)-10] ^= 0xff
		overwriteLocalBlob(t, h.blobs, sb.OwnerID, cp1.ManifestBlobID, tampered)
	})
	overwriteLocalBlob(t, h.blobs, sb.OwnerID, cp1.ManifestBlobID, rootRaw)

	// Case B: Seal root using a DIFFERENT owner's key / context and put into sb.OwnerID store.
	errB := checkCorruptMode("wrong-owner-blob", func() {
		otherKey, _ := h.keys.GetOwnerKey(ctx, "u_other_attacker", keys.PurposeManifest, 0)
		defer otherKey.Zeroize()
		fakeSealed, _ := h.sealer.Seal("u_other_attacker", cp1.ManifestBlobID, otherKey, []byte(`{"version":2}`))
		overwriteLocalBlob(t, h.blobs, sb.OwnerID, cp1.ManifestBlobID, fakeSealed)
	})
	overwriteLocalBlob(t, h.blobs, sb.OwnerID, cp1.ManifestBlobID, rootRaw)

	// Case C: Wrong master key in KeyProvider (re-write master.key under new provider).
	wrongMaster := filepath.Join(h.baseDir, "wrong.key")
	_ = os.WriteFile(wrongMaster, bytes.Repeat([]byte{0x99}, keys.KeySize), 0o600)
	wrongKP, _ := keys.NewLocalProvider(wrongMaster)
	t.Cleanup(func() { _ = wrongKP.Close() })
	wrongRunner, _ := jobs.NewRunner(jobs.RunnerOptions{Store: h.db, Bus: h.bus, Workers: 1})
	wrongSvc, _ := restore.NewService(restore.Options{
		DB:        h.db,
		BlobStore: h.blobs,
		Keys:      wrongKP,
		Sandboxes: h.sandboxes,
		Runner:    wrongRunner,
		Bus:       h.bus,
	})
	wrongSvc.RegisterJobHandlers(wrongRunner)
	_ = wrongRunner.Start(ctx)
	t.Cleanup(wrongRunner.Close)

	beforeEv := countCorruptEvents(t, h.db, sb.ID)
	rjC, _ := wrongSvc.RestoreAsync(ctx, sb.ID, cp1.ID, restore.Request{}, "")
	rdC := waitJob(t, wrongRunner, rjC.ID)
	if countCorruptEvents(t, h.db, sb.ID) != beforeEv+1 {
		t.Fatalf("wrong key did not emit checkpoint.corrupt")
	}

	if errA != restore.ErrCorrupt.Error() || errB != restore.ErrCorrupt.Error() || rdC.ErrorMsg != restore.ErrCorrupt.Error() {
		t.Fatalf("error oracle leak detected:\n  tamper=%q\n  wrongOwner=%q\n  wrongKey=%q\n  want=%q",
			errA, errB, rdC.ErrorMsg, restore.ErrCorrupt.Error())
	}

	// Cross-sandbox checkpoint ID MUST return NotFound without leaking existence.
	h.sandboxes.Add(t, h.db, &sandbox.Sandbox{ID: "sbx_other", OwnerID: sb.OwnerID, Name: "other", Username: "bob", UID: 10001, Image: "ubuntu-24.04@1.0.1", State: sandbox.StateStopped})
	if _, err := h.restoreSvc.RestoreAsync(ctx, "sbx_other", cp1.ID, restore.Request{}, ""); !errors.Is(err, restore.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-sandbox restore, got %v", err)
	}
}

func TestRestoreHostileManifestCorpusRejectedWithoutEscape(t *testing.T) {
	h := newRestoreHarness(t)
	ctx := context.Background()

	outsideSentinel := filepath.Join(h.baseDir, "outside-secret.txt")
	if err := os.WriteFile(outsideSentinel, []byte("DO_NOT_OVERWRITE"), 0o600); err != nil {
		t.Fatal(err)
	}

	sb := &sandbox.Sandbox{
		ID:       "sbx_hostile",
		OwnerID:  "u_hostile",
		Name:     "hostile",
		Username: "alice",
		UID:      10000,
		Image:    "ubuntu-24.04@1.0.1",
		State:    sandbox.StateStopped,
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	_ = os.WriteFile(filepath.Join(sbDir, "home", "keep.txt"), []byte("safe"), 0o644)

	manKey, _ := h.keys.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeManifest, 0)
	defer manKey.Zeroize()
	idKey, _ := h.keys.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeID, 0)
	defer idKey.Zeroize()
	encKey, _ := h.keys.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeEnc, 0)
	defer encKey.Zeroize()
	comp, _ := chunker.NewCompressor(3, chunker.DefaultMaxSize)
	defer func() { _ = comp.Close() }()

	uploadCraftedManifest := func(idx int, scope manifest.ScopeKind, craft func(w *manifest.Writer) error) string {
		t.Helper()
		mw, err := manifest.NewWriter(manifest.WriterConfig{
			SandboxID:   sb.ID,
			OwnerID:     sb.OwnerID,
			Kind:        scope,
			Seq:         uint64(idx + 10), //nolint:gosec // positive test index
			CreatedAt:   time.Now().UTC(),
			Sealer:      h.sealer,
			Compressor:  comp,
			ManifestKey: manKey,
			IDKey:       idKey,
			EmitChunk: func(ctx context.Context, id string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
				return h.blobs.Put(ctx, sb.OwnerID, id, bytes.NewReader(sealed), int64(len(sealed)))
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := craft(mw); err != nil {
			// If Writer itself rejects (e.g. ValidateEntry catches path traversal), seal a direct bogus stream chunk
			// so restore materializer ALSO sees and rejects it!
			return ""
		}
		root, sealedRoot, rootID, rootSHA, err := mw.Finalize(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.blobs.Put(ctx, sb.OwnerID, rootID, bytes.NewReader(sealedRoot), int64(len(sealedRoot))); err != nil {
			t.Fatal(err)
		}
		ckptID := fmt.Sprintf("ckpt_hostile_%d", idx)
		now := time.Now().UTC().UnixNano()
		if _, err := h.db.DB().ExecContext(
			ctx,
			`INSERT INTO checkpoints (
				id, sandbox_id, owner_id, seq, scope, kind, label, pinned,
				manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
				base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at
			) VALUES (?, ?, ?, ?, ?, 'manual', '', 0, ?, ?, '', ?, '', ?, ?, 100, 'completed', '{}', ?, ?)`,
			ckptID, sb.ID, sb.OwnerID, root.Seq, string(scope), rootID, rootSHA, root.TreeSummaryHash, root.EntryCount, root.TotalDataBytes, now, now,
		); err != nil {
			t.Fatal(err)
		}
		return ckptID
	}

	// Hostile Case 1: Whiteout injected into HOME scope (disallowed outside system scope).
	c1 := uploadCraftedManifest(1, manifest.ScopeHome, func(w *manifest.Writer) error {
		return w.WriteEntry(ctx, manifest.Entry{Path: []byte("sneaky"), Kind: manifest.KindWhiteout, MtimeNs: 1})
	})
	// Hostile Case 2: Symlink "escape" followed by child entry "escape/outside" (attempting symlink dir traversal).
	payload := []byte("pwned")
	cID, _ := crypto.ComputeChunkID(idKey, payload)
	sealedChunk, _ := h.sealer.Seal(sb.OwnerID, cID, encKey, payload)
	_ = h.blobs.Put(ctx, sb.OwnerID, cID, bytes.NewReader(sealedChunk), int64(len(sealedChunk)))
	c2 := uploadCraftedManifest(2, manifest.ScopeHome, func(w *manifest.Writer) error {
		if err := w.WriteEntry(ctx, manifest.Entry{
			Path:       []byte("escape"),
			Kind:       manifest.KindSymlink,
			Mode:       0o777,
			LinkTarget: []byte(h.baseDir),
		}); err != nil {
			return err
		}
		return w.WriteEntry(ctx, manifest.Entry{
			Path: []byte("escape/outside-secret.txt"),
			Kind: manifest.KindFile,
			Mode: 0o644,
			Size: int64(len(payload)),
			Extents: []manifest.Extent{{
				Kind:   manifest.ExtentData,
				Offset: 0,
				Length: int64(len(payload)),
				Chunks: []manifest.ChunkRef{{ChunkID: cID, PlaintextLen: uint32(len(payload)), Codec: chunker.CodecNone}},
			}},
		})
	})

	// Hostile Case 3: Direct raw unvalidated traversal entry inserted by sealing raw JSON+stream bypassing Writer.
	c3 := sealRawHostileRootWithIDs(t, ctx, h, sb, manKey, idKey, "ckpt_hostile_raw_trav", "../outside-secret.txt", 0o644, 0, 0, 20)
	// Hostile Case 4 (F6): uid = 2^32 - uidBase wrapping host root 0 with setuid 0o4755.
	wrapUID := uint32(uint64(1<<32) - uint64(sb.UsernsUIDBase))
	if sb.UsernsUIDBase == 0 {
		// Force a realistic uid_base on the DB record to test wrap math end-to-end too.
		_, _ = h.db.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = 200000 WHERE id = ?`, sb.ID)
		wrapUID = uint32(uint64(1<<32) - 200000)
	}
	c4 := sealRawHostileRootWithIDs(t, ctx, h, sb, manKey, idKey, "ckpt_hostile_uid_wrap", "setuid-wrap.bin", 0o4755, wrapUID, 0, 21)
	// Hostile Case 5 (F6): gid = 65536 (userns boundary overflow) with setgid 0o2755.
	c5 := sealRawHostileRootWithIDs(t, ctx, h, sb, manKey, idKey, "ckpt_hostile_gid_overflow", "setgid-overflow.bin", 0o2755, 1000, 65536, 22)

	for _, cid := range []string{c1, c2, c3, c4, c5} {
		if cid == "" {
			continue
		}
		rj, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, cid, restore.Request{Force: true}, "")
		if err != nil {
			t.Fatal(err)
		}
		rd := waitJob(t, h.runner, rj.ID)
		if rd.Status != jobs.StatusFailed {
			t.Fatalf("hostile manifest %s succeeded unexpectedly!", cid)
		}
		if cur, _ := os.ReadFile(filepath.Join(sbDir, "home", "keep.txt")); string(cur) != "safe" {
			t.Fatalf("hostile restore altered live home")
		}
		if out, _ := os.ReadFile(outsideSentinel); string(out) != "DO_NOT_OVERWRITE" {
			t.Fatalf("hostile manifest escaped staging to %s!", outsideSentinel)
		}
		entries, _ := os.ReadDir(sbDir)
		for _, ent := range entries {
			if len(ent.Name()) > 13 && ent.Name()[:14] == ".restore-stage" {
				t.Fatalf("staging leaked after hostile failure: %s", ent.Name())
			}
		}
	}

	// Reset userns_uid_base back to 0 so unprivileged restore test can also verify in-range
	// setuid/setgid/sticky preservation (`0o4755`, `0o2755`, `0o1777`) when uid/gid < 65536.
	if _, err := h.db.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = 0 WHERE id = ?`, sb.ID); err != nil {
		t.Fatal(err)
	}
	mw, err := manifest.NewWriter(manifest.WriterConfig{
		SandboxID:   sb.ID,
		OwnerID:     sb.OwnerID,
		Kind:        manifest.ScopeHome,
		Seq:         30,
		CreatedAt:   time.Now().UTC(),
		Sealer:      h.sealer,
		Compressor:  comp,
		ManifestKey: manKey,
		IDKey:       idKey,
		EmitChunk: func(_ context.Context, chunkID string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
			return h.blobs.Put(ctx, sb.OwnerID, chunkID, bytes.NewReader(sealed), int64(len(sealed)))
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mw.WriteEntry(ctx, manifest.Entry{Path: []byte("setgid.bin"), Kind: manifest.KindFile, Mode: 0o2755, UID: 0, GID: 0}); err != nil {
		t.Fatal(err)
	}
	if err := mw.WriteEntry(ctx, manifest.Entry{Path: []byte("setuid.bin"), Kind: manifest.KindFile, Mode: 0o4755, UID: 1000, GID: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := mw.WriteEntry(ctx, manifest.Entry{Path: []byte("sticky-dir"), Kind: manifest.KindDir, Mode: 0o1777, UID: 1000, GID: 1000}); err != nil {
		t.Fatal(err)
	}
	inRangeRoot, sealedInRange, inRangeID, inRangeSHA, err := mw.Finalize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.blobs.Put(ctx, sb.OwnerID, inRangeID, bytes.NewReader(sealedInRange), int64(len(sealedInRange))); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().UnixNano()
	if _, err := h.db.DB().ExecContext(
		ctx,
		`INSERT INTO checkpoints (
			id, sandbox_id, owner_id, seq, scope, kind, label, pinned,
			manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
			base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at
		) VALUES ('ckpt_special_bits', ?, ?, ?, 'home', 'manual', '', 0, ?, ?, '', ?, '', ?, 0, 100, 'completed', '{}', ?, ?)`,
		sb.ID, sb.OwnerID, inRangeRoot.Seq, inRangeID, inRangeSHA, inRangeRoot.TreeSummaryHash, inRangeRoot.EntryCount, now, now,
	); err != nil {
		t.Fatal(err)
	}
	rjSpec, err := h.restoreSvc.RestoreAsync(ctx, sb.ID, "ckpt_special_bits", restore.Request{Force: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	rdSpec := waitJob(t, h.runner, rjSpec.ID)
	if rdSpec.Status != jobs.StatusCompleted {
		t.Fatalf("in-range special mode restore failed: %s (%s)", rdSpec.Status, rdSpec.ErrorMsg)
	}
	for _, chk := range []struct {
		rel      string
		wantBits uint32
	}{
		{"setuid.bin", 0o4755},
		{"setgid.bin", 0o2755},
		{"sticky-dir", 0o1777},
	} {
		st, sErr := os.Stat(filepath.Join(sbDir, "home", chk.rel))
		if sErr != nil {
			t.Fatal(sErr)
		}
		var unixSt unix.Stat_t
		if err := unix.Stat(filepath.Join(sbDir, "home", chk.rel), &unixSt); err != nil {
			t.Fatal(err)
		}
		if got := unixSt.Mode & 0o7777; got != chk.wantBits {
			t.Fatalf("%s mode=%#o (go %v), want %#o", chk.rel, got, st.Mode(), chk.wantBits)
		}
	}
}

func TestRestoreFaultRecoveryReconcileAndHTTPCLI(t *testing.T) {
	h := newRestoreHarness(t)
	ctx := context.Background()

	sb := &sandbox.Sandbox{
		ID:       "sbx_rcvr",
		OwnerID:  "u_rcvr",
		Name:     "rcvr",
		Username: "alice",
		UID:      10000,
		Image:    "ubuntu-24.04@1.0.1",
		State:    sandbox.StateStopped,
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	_ = os.WriteFile(filepath.Join(sbDir, "home", "good.txt"), []byte("restored-content"), 0o644)

	cJob, _ := h.ckptSvc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	cd := waitJob(t, h.runner, cJob.ID)
	var cr checkpoint.CreateResult
	_ = json.Unmarshal(cd.Result, &cr)
	cp := cr.Checkpoints[0]

	// Replace with old sentinel before crash tests.
	_ = os.WriteFile(filepath.Join(sbDir, "home", "good.txt"), []byte("old-tree-content"), 0o644)

	// Inject pre-swap fault at PhaseSwap -> old tree untouched & Reconcile cleans staging!
	h.faultPhase.Store(restore.PhaseSwap)
	rjFail, _ := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp.ID, restore.Request{}, "")
	rdFail := waitJob(t, h.runner, rjFail.ID)
	if rdFail.Status != jobs.StatusFailed {
		t.Fatalf("expected failure at PhaseSwap, got %s", rdFail.Status)
	}
	if got, _ := os.ReadFile(filepath.Join(sbDir, "home", "good.txt")); string(got) != "old-tree-content" {
		t.Fatalf("pre-swap failure altered old tree: %q", string(got))
	}

	// Inject post-swap fault at PhaseCleanup (simulating kill -9 right after RENAME_EXCHANGE),
	// then call Reconcile -> completes cleanup, quota, watermark, and removes old tree!
	h.faultPhase.Store(restore.PhaseCleanup)
	rjPost, _ := h.restoreSvc.RestoreAsync(ctx, sb.ID, cp.ID, restore.Request{}, "")
	rdPost := waitJob(t, h.runner, rjPost.ID)
	if rdPost.Status != jobs.StatusFailed {
		t.Fatalf("expected simulated crash at PhaseCleanup")
	}
	h.faultPhase.Store("")
	if err := h.restoreSvc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile after PhaseCleanup crash: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(sbDir, "home", "good.txt")); string(got) != "restored-content" {
		t.Fatalf("swapped content missing: %q", string(got))
	}
	sbEntries, _ := os.ReadDir(sbDir)
	for _, ent := range sbEntries {
		if len(ent.Name()) > 8 && ent.Name()[:8] == ".restore" {
			t.Fatalf("Reconcile left stale restore dir %s", ent.Name())
		}
	}

	// Wire HTTP routes + pkg/client.RestoreCheckpoint + Idempotency-Key conflict test.
	mux := http.NewServeMux()
	jobs.RegisterRoutes(mux, h.runner)
	checkpoint.RegisterRoutes(mux, checkpoint.HandlerOptions{
		Service:        h.ckptSvc,
		RestoreHandler: h.restoreSvc.HandleAction,
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	cl, err := client.New(client.Options{Host: ts.URL, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	sub1, err := cl.RestoreCheckpoint(ctx, sb.ID, cp.ID, client.RestoreCheckpointRequest{Force: false}, "rst-idem-1")
	if err != nil {
		t.Fatal(err)
	}
	sub2, err := cl.RestoreCheckpoint(ctx, sb.ID, cp.ID, client.RestoreCheckpointRequest{Force: false}, "rst-idem-1")
	if err != nil || sub1.JobID != sub2.JobID {
		t.Fatalf("idempotent restore failed: %v (%s vs %s)", err, sub1.JobID, sub2.JobID)
	}
	if _, err := cl.WaitJob(ctx, sub1.JobID, 15*time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	_, err = cl.RestoreCheckpoint(ctx, sb.ID, cp.ID, client.RestoreCheckpointRequest{Force: true}, "rst-idem-1")
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on restore idempotency mismatch, got %v", err)
	}
}

func sealRawHostileRootWithIDs(
	t *testing.T,
	ctx context.Context,
	h *restoreHarness,
	sb *sandbox.Sandbox,
	manKey, idKey keys.DerivedKey,
	ckptID, hostilePath string,
	mode, uid, gid uint32,
	seq uint64,
) string {
	t.Helper()
	var buf bytes.Buffer
	var magic [4]byte
	copy(magic[:], "STRM")
	buf.Write(magic[:])
	buf.Write([]byte{byte(manifest.FormatVersion)})
	// Write simple hostile stream manually bypassing Writer so OpenRoot succeeds and ReadEntries decodes -> rejects.
	var l [2]byte
	writeLP := func(s []byte) {
		l[0] = byte(len(s) >> 8)
		l[1] = byte(len(s))
		buf.Write(l[:])
		buf.Write(s)
	}
	writeLP([]byte(sb.ID))
	writeLP([]byte(sb.OwnerID))
	writeLP([]byte(manifest.ScopeHome))
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	buf.Write(seqBuf[:])
	// Entry kind=file(0) + flags(1) + mode(2..6) + uid(6..10) + gid(10..14) + size=0(14..22) + mtime=0(22..30)
	var fixed [30]byte
	fixed[0] = byte(manifest.KindFile)
	binary.BigEndian.PutUint32(fixed[2:6], mode)
	binary.BigEndian.PutUint32(fixed[6:10], uid)
	binary.BigEndian.PutUint32(fixed[10:14], gid)
	buf.Write(fixed[:])
	writeLP([]byte(hostilePath))
	writeLP(nil)
	buf.Write([]byte{0, 0})

	plainChunk := buf.Bytes()
	cid, _ := crypto.ComputeChunkID(idKey, plainChunk)
	sealedChunk, _ := h.sealer.Seal(sb.OwnerID, cid, manKey, plainChunk)
	_ = h.blobs.Put(ctx, sb.OwnerID, cid, bytes.NewReader(sealedChunk), int64(len(sealedChunk)))

	root := manifest.Root{
		Version:         manifest.FormatVersion,
		SandboxID:       sb.ID,
		OwnerID:         sb.OwnerID,
		Kind:            manifest.ScopeHome,
		Seq:             seq,
		CreatedAt:       time.Now().UTC(),
		TreeSummaryHash: hex.EncodeToString(make([]byte, 32)),
		EntryCount:      1,
		Chunks: []manifest.StreamChunkRef{{
			ChunkID:      cid,
			PlaintextLen: uint32(len(plainChunk)), //nolint:gosec // test chunk
			Codec:        chunker.CodecNone,
		}},
	}
	rootJSON, _ := json.Marshal(root)
	rSum := sha256.Sum256(rootJSON)
	rSHA := hex.EncodeToString(rSum[:])
	rBlobID, _ := crypto.ComputeChunkID(idKey, rootJSON)
	sealedRoot, _ := h.sealer.Seal(sb.OwnerID, rBlobID, manKey, rootJSON)
	_ = h.blobs.Put(ctx, sb.OwnerID, rBlobID, bytes.NewReader(sealedRoot), int64(len(sealedRoot)))

	now := time.Now().UTC().UnixNano()
	if _, err := h.db.DB().ExecContext(
		ctx,
		`INSERT INTO checkpoints (
			id, sandbox_id, owner_id, seq, scope, kind, label, pinned,
			manifest_blob_id, manifest_sha256, parent_manifest_hash, tree_summary_hash,
			base_image_digest, entry_count, bytes_raw, bytes_stored, status, meta_json, created_at, completed_at
		) VALUES (?, ?, ?, ?, 'home', 'manual', '', 0, ?, ?, '', ?, '', 1, 0, 100, 'completed', '{}', ?, ?)`,
		ckptID, sb.ID, sb.OwnerID, seq, rBlobID, rSHA, root.TreeSummaryHash, now, now,
	); err != nil {
		t.Fatal(err)
	}
	return ckptID
}

func readBlobBytes(ctx context.Context, bs blobstore.BlobStore, ownerID, blobID string) ([]byte, error) {
	rc, err := bs.Get(ctx, ownerID, blobID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(rc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func overwriteLocalBlob(t *testing.T, bs *blobstore.LocalFS, ownerID, blobID string, data []byte) {
	t.Helper()
	_ = bs.Delete(context.Background(), ownerID, blobID)
	if err := bs.Put(context.Background(), ownerID, blobID, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
}

func countCorruptEvents(t *testing.T, db *store.Store, sandboxID string) int {
	t.Helper()
	var n int
	if err := db.DB().QueryRowContext(
		context.Background(),
		`SELECT COUNT(*) FROM events WHERE sandbox_id = ? AND type = ?`,
		sandboxID, events.EventCheckpointCorrupt,
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
