//go:build linux

package checkpoint_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/pkg/client"
)

type memSandboxes struct {
	mu  sync.RWMutex
	sbs map[string]*sandbox.Sandbox
	dir string
}

func (m *memSandboxes) Add(t *testing.T, st *store.Store, sb *sandbox.Sandbox) string {
	t.Helper()
	sbDir := filepath.Join(m.dir, sb.ID)
	for _, sub := range []string{"upper", "work", "home", "etc", "logs", "rootfs"} {
		if err := os.MkdirAll(filepath.Join(sbDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().UnixNano()
	if _, err := st.DB().ExecContext(
		context.Background(),
		`INSERT OR IGNORE INTO owners (id, next_uid, key_version, created_at, updated_at) VALUES (?, 10000, 1, ?, ?)`,
		sb.OwnerID, now, now,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().ExecContext(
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

type mockFreezer struct {
	mu      sync.Mutex
	freezes []string
	thaws   []string
}

func (f *mockFreezer) Freeze(_ context.Context, id string) error {
	f.mu.Lock()
	f.freezes = append(f.freezes, id)
	f.mu.Unlock()
	return nil
}

func (f *mockFreezer) Thaw(_ context.Context, id string) error {
	f.mu.Lock()
	f.thaws = append(f.thaws, id)
	f.mu.Unlock()
	return nil
}

type fakeBlobHTTPServer struct {
	mu     sync.RWMutex
	token  string
	owners map[string]map[string][]byte

	putCalls      atomic.Int64
	checkCalls    atomic.Int64
	transient503s atomic.Int64
	quotaCode     atomic.Int32 // e.g., 402 or 507
	alwaysDown    atomic.Bool
}

func newFakeBlobHTTPServer(token string) *fakeBlobHTTPServer {
	return &fakeBlobHTTPServer{
		token:  token,
		owners: make(map[string]map[string][]byte),
	}
}

func (f *fakeBlobHTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.alwaysDown.Load() {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	owner := r.Header.Get("X-Strata-Owner")
	if err := blobstore.ValidateOwner(owner); err != nil {
		http.Error(w, "bad owner", http.StatusBadRequest)
		return
	}

	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/blobs:check":
		f.checkCalls.Add(1)
		var req struct {
			IDs []string `json:"ids"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		f.mu.RLock()
		blobs := f.owners[owner]
		missing := make([]string, 0)
		for _, id := range req.IDs {
			if _, ok := blobs[id]; !ok {
				missing = append(missing, id)
			}
		}
		f.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"missing": missing})

	case r.Method == http.MethodGet && r.URL.Path == "/v1/blobs:usage":
		f.mu.RLock()
		blobs := f.owners[owner]
		var totalBytes, count int64
		for _, b := range blobs {
			totalBytes += int64(len(b))
			count++
		}
		f.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"bytes": totalBytes, "count": count})

	case r.Method == http.MethodGet && r.URL.Path == "/v1/blobs":
		prefix := r.URL.Query().Get("prefix")
		cursor := r.URL.Query().Get("cursor")
		limit := 1000
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed < limit {
				limit = parsed
			}
		}
		f.mu.RLock()
		blobs := f.owners[owner]
		all := make([]string, 0, len(blobs))
		for id := range blobs {
			if strings.HasPrefix(id, prefix) && (cursor == "" || id > cursor) {
				all = append(all, id)
			}
		}
		f.mu.RUnlock()
		sort.Strings(all)
		next := ""
		if len(all) > limit {
			all = all[:limit]
			next = all[len(all)-1]
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ids": all, "next": next})

	case strings.HasPrefix(r.URL.Path, "/v1/blobs/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/blobs/")
		switch r.Method {
		case http.MethodHead:
			f.mu.RLock()
			_, ok := f.owners[owner][id]
			f.mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			f.mu.RLock()
			data, ok := f.owners[owner][id]
			f.mu.RUnlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		case http.MethodPut:
			f.putCalls.Add(1)
			if code := f.quotaCode.Load(); code != 0 {
				http.Error(w, "quota exceeded", int(code))
				return
			}
			if n := f.transient503s.Load(); n > 0 {
				if f.transient503s.Add(-1) >= 0 {
					http.Error(w, "transient busy", http.StatusServiceUnavailable)
					return
				}
			}
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read failed", http.StatusBadRequest)
				return
			}
			f.mu.Lock()
			if f.owners[owner] == nil {
				f.owners[owner] = make(map[string][]byte)
			}
			if prev, exists := f.owners[owner][id]; exists && !bytes.Equal(prev, raw) {
				f.mu.Unlock()
				http.Error(w, "conflict", http.StatusConflict)
				return
			}
			f.owners[owner][id] = raw
			f.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case http.MethodDelete:
			f.mu.Lock()
			delete(f.owners[owner], id)
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}

	default:
		http.NotFound(w, r)
	}
}

type harness struct {
	baseDir    string
	db         *store.Store
	bus        *events.Bus
	blobs      blobstore.BlobStore
	keys       keys.KeyProvider
	sandboxes  *memSandboxes
	freezer    *mockFreezer
	runner     *jobs.Runner
	svc        *checkpoint.Service
	faultPhase atomic.Value // string
}

func newTestHarness(t *testing.T, customBlobs blobstore.BlobStore) *harness {
	t.Helper()
	ctx := context.Background()
	base := t.TempDir()

	db, err := store.Open(ctx, filepath.Join(base, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	masterPath := filepath.Join(base, "master.key")
	if err := os.WriteFile(masterPath, bytes.Repeat([]byte{0x42}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(masterPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kp.Close() })

	bs := customBlobs
	if bs == nil {
		lfs, lErr := blobstore.NewLocalFS(filepath.Join(base, "blobs"))
		if lErr != nil {
			t.Fatal(lErr)
		}
		t.Cleanup(func() { _ = lfs.Close() })
		bs = lfs
	}

	bus := events.NewBus(db, 256)
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: db, Bus: bus, Workers: 4})
	if err != nil {
		t.Fatal(err)
	}
	sbs := &memSandboxes{sbs: make(map[string]*sandbox.Sandbox), dir: filepath.Join(base, "sandboxes")}
	frz := &mockFreezer{}

	h := &harness{
		baseDir:   base,
		db:        db,
		bus:       bus,
		blobs:     bs,
		keys:      kp,
		sandboxes: sbs,
		freezer:   frz,
		runner:    runner,
	}
	h.faultPhase.Store("")

	svc, err := checkpoint.NewService(checkpoint.Options{
		DB:             db,
		BlobStore:      bs,
		Keys:           kp,
		Sandboxes:      sbs,
		Images:         fakeImages{},
		Freezer:        frz,
		Bus:            bus,
		Runner:         runner,
		Cipher:         crypto.CipherXChaCha20Poly1305,
		Parallelism:    4,
		MaxRetries:     2,
		RetryBaseDelay: 5 * time.Millisecond,
		FaultHook: func(phase, _ string) error {
			target, _ := h.faultPhase.Load().(string)
			if target != "" && target == phase {
				return fmt.Errorf("injected crash at phase %s", phase)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	svc.RegisterJobHandlers(runner)
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)
	h.svc = svc
	return h
}

func waitJobDone(t *testing.T, r *jobs.Runner, jobID string) jobs.Job {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		j, err := r.Get(context.Background(), jobID)
		if err != nil {
			t.Fatal(err)
		}
		if j.Status == jobs.StatusCompleted || j.Status == jobs.StatusFailed || j.Status == jobs.StatusCanceled {
			return j
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for job %s", jobID)
	return jobs.Job{}
}

func makeIncompressible(size int, seed byte) []byte {
	buf := make([]byte, size)
	_, _ = rand.Read(buf)
	if len(buf) > 0 {
		buf[0] = seed
	}
	return buf
}

func TestCheckpointLocalFSAndIncrementalDedupe(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	sb := &sandbox.Sandbox{
		ID:            "sbx_inc01",
		OwnerID:       "u_alice",
		Name:          "dev",
		Username:      "alice",
		UID:           10000,
		Image:         "ubuntu-24.04@1.0.1",
		State:         sandbox.StateRunning,
		UsernsUIDBase: 0,
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)

	// Populate system upper & home with random (>1 MiB) + compressible files.
	bigSys := makeIncompressible(1500*1024, 0x11)
	if err := os.MkdirAll(filepath.Join(sbDir, "upper", "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "upper", "etc", "big.bin"), bigSys, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "upper", "etc", "note.txt"), []byte("sys-v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	bigHome := makeIncompressible(1400*1024, 0x22)
	if err := os.WriteFile(filepath.Join(sbDir, "home", "data.bin"), bigHome, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "home", "readme.md"), []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}

	// First checkpoint (both scopes, consistent mode verifies Freeze/Thaw).
	job1, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{
		Scope: checkpoint.ScopeBoth,
		Mode:  "consistent",
		Label: "base",
	}, "idem-1")
	if err != nil {
		t.Fatal(err)
	}
	done1 := waitJobDone(t, h.runner, job1.ID)
	if done1.Status != jobs.StatusCompleted {
		t.Fatalf("job1 failed: %s", done1.ErrorMsg)
	}
	var res1 checkpoint.CreateResult
	if err := json.Unmarshal(done1.Result, &res1); err != nil {
		t.Fatal(err)
	}
	if len(res1.Checkpoints) != 2 {
		t.Fatalf("expected 2 checkpoints, got %d", len(res1.Checkpoints))
	}
	for _, cp := range res1.Checkpoints {
		if cp.EntryCount == 0 || cp.BytesRaw == 0 {
			t.Fatalf("expected non-empty checkpoint entries and raw bytes, got %+v", cp)
		}
	}
	if res1.ChunksUploaded < 4 || res1.BytesUploaded == 0 {
		t.Fatalf("unexpected upload stats for initial checkpoint: %+v", res1)
	}

	// Modify only one small file in upper and one small file in home.
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(sbDir, "upper", "etc", "note.txt"), []byte("sys-v2-changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "home", "small.txt"), []byte("new-small-file"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Second checkpoint must only upload small delta chunks + new manifest blobs.
	job2, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{
		Scope: checkpoint.ScopeBoth,
		Kind:  checkpoint.KindAuto,
		Label: "inc",
	}, "idem-2")
	if err != nil {
		t.Fatal(err)
	}
	done2 := waitJobDone(t, h.runner, job2.ID)
	if done2.Status != jobs.StatusCompleted {
		t.Fatalf("job2 failed: %s", done2.ErrorMsg)
	}
	var res2 checkpoint.CreateResult
	if err := json.Unmarshal(done2.Result, &res2); err != nil {
		t.Fatal(err)
	}
	if res2.BytesUploaded >= 256*1024 {
		t.Fatalf("expected incremental delta upload << 256 KiB, uploaded %d bytes (%+v)", res2.BytesUploaded, res2)
	}
	if res2.ChunksDeduped < 2 {
		t.Fatalf("expected >= 2 deduped big chunks across index cache hits, got %+v", res2)
	}

	// Verify ForceRehash STILL dedupes identical chunks via BlobStore.Check!
	job3, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{
		Scope:       string(manifest.ScopeHome),
		ForceRehash: true,
	}, "idem-3")
	if err != nil {
		t.Fatal(err)
	}
	done3 := waitJobDone(t, h.runner, job3.ID)
	if done3.Status != jobs.StatusCompleted {
		t.Fatalf("job3 failed: %s", done3.ErrorMsg)
	}
	var res3 checkpoint.CreateResult
	if err := json.Unmarshal(done3.Result, &res3); err != nil {
		t.Fatal(err)
	}
	// Manifest root changes slightly (seq/timestamp), data chunks dedupe completely.
	if res3.ChunksDeduped == 0 {
		t.Fatalf("expected ForceRehash to dedupe chunks via BlobStore.Check, got %+v", res3)
	}

	// Decrypt and read back latest home checkpoint via manifest reader to prove durability.
	manKey, err := h.keys.GetOwnerKey(ctx, sb.OwnerID, keys.PurposeManifest, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer manKey.Zeroize()
	sealer, err := crypto.NewSealer(crypto.WithCipher(crypto.CipherXChaCha20Poly1305))
	if err != nil {
		t.Fatal(err)
	}
	latestHome := res3.Checkpoints[0]
	rc, err := h.blobs.Get(ctx, sb.OwnerID, latestHome.ManifestBlobID)
	if err != nil {
		t.Fatal(err)
	}
	sealedRoot, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	root, _, err := manifest.OpenRoot(sealer, manKey, sb.OwnerID, sb.ID, manifest.ScopeHome, latestHome.ManifestBlobID, latestHome.ManifestSHA256, sealedRoot)
	if err != nil {
		t.Fatal(err)
	}
	var entries []manifest.Entry
	err = manifest.ReadEntries(ctx, root, sealer, manKey, func(ctx context.Context, chunkID string) ([]byte, error) {
		r, gErr := h.blobs.Get(ctx, sb.OwnerID, chunkID)
		if gErr != nil {
			return nil, gErr
		}
		defer func() { _ = r.Close() }()
		return io.ReadAll(r)
	}, func(e manifest.Entry) error {
		entries = append(entries, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sumHash, err := manifest.ComputeTreeSummaryHash(entries)
	if err != nil {
		t.Fatal(err)
	}
	if root.TreeSummaryHash != sumHash {
		t.Fatalf("tree summary hash mismatch")
	}
}

func TestCheckpointFaultInjectionResumeAndTwoPhaseAtomicity(t *testing.T) {
	phases := []string{
		checkpoint.PhaseScan,
		checkpoint.PhaseUpload,
		checkpoint.PhaseManifestUpload,
		checkpoint.PhaseCommit,
	}
	for _, failAt := range phases {
		t.Run("crash_at_"+failAt, func(t *testing.T) {
			ctx := context.Background()
			base := t.TempDir()
			dbPath := filepath.Join(base, "strata.db")
			masterPath := filepath.Join(base, "master.key")
			if err := os.WriteFile(masterPath, bytes.Repeat([]byte{0x77}, keys.KeySize), 0o600); err != nil {
				t.Fatal(err)
			}
			blobsDir := filepath.Join(base, "blobs")
			sbsDir := filepath.Join(base, "sandboxes")
			sbID := "sbx_crash_" + failAt
			sbDir := filepath.Join(sbsDir, sbID)
			for _, sub := range []string{"upper", "home"} {
				if err := os.MkdirAll(filepath.Join(sbDir, sub), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(sbDir, "home", "payload.bin"), makeIncompressible(600*1024, 0x33), 0o644); err != nil {
				t.Fatal(err)
			}

			// Start phase 1 daemon, inject crash at failAt.
			db1, err := store.Open(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			kp1, _ := keys.NewLocalProvider(masterPath)
			bs1, _ := blobstore.NewLocalFS(blobsDir)
			sbs1 := &memSandboxes{sbs: make(map[string]*sandbox.Sandbox), dir: sbsDir}
			sbs1.Add(t, db1, &sandbox.Sandbox{
				ID:            sbID,
				OwnerID:       "u_crash",
				Name:          "crash",
				Username:      "bob",
				UID:           10000,
				Image:         "ubuntu-24.04@1.0.1",
				State:         sandbox.StateStopped,
				UsernsUIDBase: 0,
			})
			runner1, _ := jobs.NewRunner(jobs.RunnerOptions{Store: db1, Workers: 1})
			svc1, err := checkpoint.NewService(checkpoint.Options{
				DB:        db1,
				BlobStore: bs1,
				Keys:      kp1,
				Sandboxes: sbs1,
				Runner:    runner1,
				FaultHook: func(phase, _ string) error {
					if phase == failAt {
						return fmt.Errorf("simulated crash at %s", phase)
					}
					return nil
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			svc1.RegisterJobHandlers(runner1)
			if err := runner1.Start(ctx); err != nil {
				t.Fatal(err)
			}

			job, err := svc1.CreateAsync(ctx, sbID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "crash-idem")
			if err != nil {
				t.Fatal(err)
			}
			done1 := waitJobDone(t, runner1, job.ID)
			if done1.Status != jobs.StatusFailed {
				t.Fatalf("expected injected failure at %s, got %s", failAt, done1.Status)
			}

			// Two-phase invariant: ZERO checkpoint rows exist before PhaseCommit completes!
			list1, err := svc1.List(ctx, sbID, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(list1) != 0 {
				t.Fatalf("expected 0 committed checkpoints after crash at %s, got %d", failAt, len(list1))
			}

			var runCheckpointID, runPhase string
			if err := db1.DB().QueryRowContext(ctx, `SELECT checkpoint_id, phase FROM checkpoint_runs WHERE job_id = ?`, job.ID).Scan(&runCheckpointID, &runPhase); err != nil {
				t.Fatal(err)
			}
			if runPhase != checkpoint.PhaseFailed {
				t.Fatalf("expected run phase failed, got %q", runPhase)
			}

			runner1.Close()
			_ = svc1.Close()
			_ = bs1.Close()
			_ = kp1.Close()
			_ = db1.Close()

			// Simulate crash recovery: re-open DB and re-queue interrupted job WITHOUT fault hook.
			db2, err := store.Open(ctx, dbPath)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db2.Close() }()
			if _, err := db2.DB().ExecContext(ctx, `UPDATE jobs SET status = 'running', error_msg = '' WHERE id = ?`, job.ID); err != nil {
				t.Fatal(err)
			}

			kp2, _ := keys.NewLocalProvider(masterPath)
			defer func() { _ = kp2.Close() }()
			bs2, _ := blobstore.NewLocalFS(blobsDir)
			defer func() { _ = bs2.Close() }()
			sbs2 := &memSandboxes{sbs: map[string]*sandbox.Sandbox{
				sbID: {
					ID:            sbID,
					OwnerID:       "u_crash",
					Name:          "crash",
					Username:      "bob",
					UID:           10000,
					Image:         "ubuntu-24.04@1.0.1",
					State:         sandbox.StateStopped,
					UsernsUIDBase: 0,
				},
			}, dir: sbsDir}
			runner2, _ := jobs.NewRunner(jobs.RunnerOptions{Store: db2, Workers: 1})
			svc2, err := checkpoint.NewService(checkpoint.Options{
				DB:        db2,
				BlobStore: bs2,
				Keys:      kp2,
				Sandboxes: sbs2,
				Runner:    runner2,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = svc2.Close() }()
			svc2.RegisterJobHandlers(runner2)
			if err := runner2.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer runner2.Close()

			done2 := waitJobDone(t, runner2, job.ID)
			if done2.Status != jobs.StatusCompleted {
				t.Fatalf("resumed job failed: %s", done2.ErrorMsg)
			}
			list2, err := svc2.List(ctx, sbID, "")
			if err != nil {
				t.Fatal(err)
			}
			if len(list2) != 1 || list2[0].ID != runCheckpointID {
				t.Fatalf("expected resumed checkpoint %s, got %+v", runCheckpointID, list2)
			}
		})
	}
}

func TestCheckpointHTTPErrorPolicyAndOutageIsolation(t *testing.T) {
	srvLogic := newFakeBlobHTTPServer("tok_secret")
	ts := httptest.NewServer(srvLogic)
	defer ts.Close()

	httpBlobs, err := blobstore.NewHTTP(blobstore.HTTPConfig{
		URL:                      ts.URL,
		TokenFile:                writeTokenFile(t, "tok_secret"),
		MaxRetries:               2,
		RetryBaseDelay:           2 * time.Millisecond,
		AllowInsecureHTTPForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = httpBlobs.Close() }()

	h := newTestHarness(t, httpBlobs)
	ctx := context.Background()
	sb := &sandbox.Sandbox{
		ID:            "sbx_http01",
		OwnerID:       "u_http",
		Name:          "httpbox",
		Username:      "alice",
		UID:           10000,
		Image:         "ubuntu-24.04@1.0.1",
		State:         sandbox.StateRunning,
		UsernsUIDBase: 0,
	}
	sbDir := h.sandboxes.Add(t, h.db, sb)
	if err := os.WriteFile(filepath.Join(sbDir, "home", "a.txt"), []byte("hello http"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Transient 503 on Put MUST be retried with seekable body and succeed.
	srvLogic.transient503s.Store(2)
	j1, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	if err != nil {
		t.Fatal(err)
	}
	if d := waitJobDone(t, h.runner, j1.ID); d.Status != jobs.StatusCompleted {
		t.Fatalf("expected transient 503 retry to succeed, got %s: %s", d.Status, d.ErrorMsg)
	}

	// 2. 402/507 quota exceeded MUST fail fast without retry loops.
	if err := os.WriteFile(filepath.Join(sbDir, "home", "b.txt"), []byte("new-blob"), 0o644); err != nil {
		t.Fatal(err)
	}
	srvLogic.quotaCode.Store(http.StatusInsufficientStorage)
	putsBefore := srvLogic.putCalls.Load()
	j2, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	if err != nil {
		t.Fatal(err)
	}
	d2 := waitJobDone(t, h.runner, j2.ID)
	if d2.Status != jobs.StatusFailed || !strings.Contains(strings.ToLower(d2.ErrorMsg), "quota") {
		t.Fatalf("expected quota failure, got status=%s err=%q", d2.Status, d2.ErrorMsg)
	}
	if srvLogic.putCalls.Load()-putsBefore > 2 {
		t.Fatalf("expected quota error NOT to retry loop, put calls=%d", srvLogic.putCalls.Load()-putsBefore)
	}
	srvLogic.quotaCode.Store(0)

	// 3. Complete BlobStore outage fails checkpoint cleanly and does NOT alter running sandbox state.
	srvLogic.alwaysDown.Store(true)
	j3, err := h.svc.CreateAsync(ctx, sb.ID, checkpoint.CreateRequest{Scope: string(manifest.ScopeHome)}, "")
	if err != nil {
		t.Fatal(err)
	}
	d3 := waitJobDone(t, h.runner, j3.ID)
	if d3.Status != jobs.StatusFailed {
		t.Fatalf("expected outage failure, got %s", d3.Status)
	}
	gotSB, err := h.sandboxes.Get(ctx, sb.ID)
	if err != nil || gotSB.State != sandbox.StateRunning {
		t.Fatalf("outage affected running sandbox: %+v err=%v", gotSB, err)
	}
	var dbState string
	if err := h.db.DB().QueryRowContext(ctx, `SELECT state FROM sandboxes WHERE id = ?`, sb.ID).Scan(&dbState); err != nil {
		t.Fatal(err)
	}
	if dbState != string(sandbox.StateRunning) {
		t.Fatalf("db state changed on blobstore outage: %q", dbState)
	}
}

func TestCheckpointConcurrencyIdempotencyHTTPAPIAndClient(t *testing.T) {
	h := newTestHarness(t, nil)
	ctx := context.Background()

	mux := http.NewServeMux()
	jobs.RegisterRoutes(mux, h.runner)
	checkpoint.RegisterRoutes(mux, checkpoint.HandlerOptions{Service: h.svc})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cl, err := client.New(client.Options{Host: srv.URL, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}

	var ids []string
	for i := range 4 {
		id := fmt.Sprintf("sbx_conc%d", i)
		sbDir := h.sandboxes.Add(t, h.db, &sandbox.Sandbox{
			ID:            id,
			OwnerID:       "u_conc",
			Name:          fmt.Sprintf("box-%d", i),
			Username:      "alice",
			UID:           uint32(10000 + i),
			Image:         "ubuntu-24.04@1.0.1",
			State:         sandbox.StateRunning,
			UsernsUIDBase: 200000,
		})
		if err := os.WriteFile(filepath.Join(sbDir, "home", "f.txt"), []byte(fmt.Sprintf("payload-%d", i)), 0o644); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}

	// Launch concurrent checkpoints under -race and verify Idempotency-Key replay vs conflict.
	var wg sync.WaitGroup
	errs := make(chan error, len(ids))
	for _, id := range ids {
		wg.Add(1)
		go func(sbID string) {
			defer wg.Done()
			req := client.CreateCheckpointRequest{Scope: "home", Label: "conc"}
			j1, cErr := cl.CreateCheckpoint(ctx, sbID, req, "key-"+sbID)
			if cErr != nil {
				errs <- cErr
				return
			}
			j2, cErr := cl.CreateCheckpoint(ctx, sbID, req, "key-"+sbID)
			if cErr != nil {
				errs <- cErr
				return
			}
			if j1.JobID != j2.JobID {
				errs <- fmt.Errorf("idempotency mismatch for %s: %s != %s", sbID, j1.JobID, j2.JobID)
				return
			}
			if _, wErr := cl.WaitJob(ctx, j1.JobID, 15*time.Millisecond, nil); wErr != nil {
				errs <- wErr
				return
			}
			cps, lErr := cl.ListCheckpoints(ctx, sbID, "home")
			if lErr != nil || len(cps) != 1 {
				errs <- fmt.Errorf("list %s len=%d: %w", sbID, len(cps), lErr)
				return
			}
			got, gErr := cl.GetCheckpoint(ctx, sbID, cps[0].ID)
			if gErr != nil || got.ID != cps[0].ID {
				errs <- fmt.Errorf("get %s got=%+v: %w", sbID, got, gErr)
				return
			}
		}(id)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	// Different payload with reused Idempotency-Key must return 409 Conflict.
	_, err = cl.CreateCheckpoint(ctx, ids[0], client.CreateCheckpointRequest{Scope: "system", Label: "mismatch"}, "key-"+ids[0])
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusConflict {
		t.Fatalf("expected HTTP 409 on idempotency mismatch, got %v", err)
	}

	// Unknown checkpoint returns 404.
	_, err = cl.GetCheckpoint(ctx, ids[0], "ckpt_doesnotexist")
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected HTTP 404 on unknown checkpoint, got %v", err)
	}
	_ = sql.ErrNoRows
}

func writeTokenFile(t *testing.T, tok string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
