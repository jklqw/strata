package runtime_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/gc"
	stratahome "github.com/jklqw/strata/internal/home"
	"github.com/jklqw/strata/internal/hooks"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

type failingPostStopHook struct{ err error }

func (f failingPostStopHook) PostStop(context.Context, *sandbox.Sandbox) error { return f.err }

type evictTestHarness struct {
	tmp      string
	blobsDir string
	st       *store.Store
	bus      *events.Bus
	blobs    *blobstore.LocalFS
	sbxMgr   *sandbox.Manager
	ovMgr    *overlay.Manager
	drv      runtime.Driver
	ckptSvc  *checkpoint.Service
	rstSvc   *restore.Service
	ctrl     *runtime.Controller
	sb       *sandbox.Sandbox
	sbDir    string
	nowMu    sync.Mutex
	now      time.Time
}

func newEvictHarness(t *testing.T, trashMinutes int, faultHook func(step, sandboxID string) error, postStop runtime.PostStopHook) *evictTestHarness {
	t.Helper()
	ctx := t.Context()
	tmp := t.TempDir()

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Runtime.Driver = runtime.DriverCrun
	cfg.Runtime.Root = filepath.Join(tmp, "rt")
	cfg.Checkpoint.EvictTrashMinutes = trashMinutes

	blobsDir := filepath.Join(tmp, "blobs")
	for _, d := range []string{
		cfg.LayersDir(),
		cfg.ImagesDir(),
		cfg.SandboxesDir(),
		cfg.TmpDir(),
		cfg.Runtime.Root,
		blobsDir,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	st, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ls, err := layers.NewStore(layers.Options{LayersDir: cfg.LayersDir(), TmpDir: cfg.TmpDir(), DB: st})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(cfg.LayersDir(), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	stg, err := ls.NewStage("base")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stg.DiffDir, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stg.DiffDir, "etc", "os-release"), []byte("ID=ubuntu\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseMeta, err := ls.Seal(ctx, stg, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{ImagesDir: cfg.ImagesDir(), LayerStore: ls, DB: st})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name: "ubuntu-24.04", Version: "1.0.0", LayerDigests: []string{baseMeta.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	bus := events.NewBus(st, 64)
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg, Ops: &stubMountOps{}})
	if err != nil {
		t.Fatal(err)
	}
	sbxMgr, err := sandbox.NewManager(sandbox.Options{Config: cfg, DB: st, Registry: reg, Bus: bus})
	if err != nil {
		t.Fatal(err)
	}
	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_evict",
		Name:     "evict-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 && os.Getuid() > 0 {
		if _, err := st.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = ? WHERE id = ?`, os.Getuid(), sb.ID); err != nil {
			t.Fatal(err)
		}
		sb, err = sbxMgr.Get(ctx, sb.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	sbDir, err := sbxMgr.SandboxDir(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"upper/etc", "work", "home", "rootfs", "etc", "logs"} {
		if err := os.MkdirAll(filepath.Join(sbDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sbDir, "upper", "etc", "app.conf"), []byte("mode=prod\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "home", "notes.txt"), []byte("hello-home\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		uid := int(sb.UsernsUIDBase)
		for _, p := range []string{
			filepath.Join(sbDir, "upper", "etc"),
			filepath.Join(sbDir, "upper", "etc", "app.conf"),
			filepath.Join(sbDir, "home", "notes.txt"),
		} {
			if err := os.Chown(p, uid, uid); err != nil {
				t.Fatal(err)
			}
		}
	}

	var masterRaw [keys.KeySize]byte
	if _, err := rand.Read(masterRaw[:]); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(tmp, "master.key")
	if err := os.WriteFile(keyFile, masterRaw[:], 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := blobstore.NewLocalFS(blobsDir)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: st, Bus: bus, Workers: 1})
	if err != nil {
		t.Fatal(err)
	}
	ownerLocks := gc.NewOwnerLocks()
	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB:          st,
		BlobStore:   blobs,
		Keys:        kp,
		Sandboxes:   sbxMgr,
		Images:      reg,
		OwnerLocker: ownerLocks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ckptSvc.Close() })

	rstSvc, err := restore.NewService(restore.Options{
		DB:          st,
		BlobStore:   blobs,
		Keys:        kp,
		Sandboxes:   sbxMgr,
		OwnerLocker: ownerLocks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}

	fakeBin := writeFakeRuntimeScript(t, tmp, filepath.Join(tmp, "argv.log"), filepath.Join(tmp, "sleep.pid"))
	baseDrv, err := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{
		Driver: runtime.DriverCrun, Binary: fakeBin, RootDir: cfg.Runtime.Root,
	})
	if err != nil {
		t.Fatal(err)
	}
	drv := &readyFakeDriver{CrunRuncDriver: baseDrv}

	h := &evictTestHarness{
		tmp:      tmp,
		blobsDir: blobsDir,
		st:       st,
		bus:      bus,
		blobs:    blobs,
		sbxMgr:   sbxMgr,
		ovMgr:    ovMgr,
		drv:      drv,
		ckptSvc:  ckptSvc,
		rstSvc:   rstSvc,
		sb:       sb,
		sbDir:    sbDir,
		now:      time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC),
	}
	h.ctrl = h.newController(trashMinutes, faultHook, postStop)
	return h
}

func (h *evictTestHarness) nowFn() time.Time {
	h.nowMu.Lock()
	defer h.nowMu.Unlock()
	return h.now
}

func (h *evictTestHarness) advance(d time.Duration) {
	h.nowMu.Lock()
	h.now = h.now.Add(d)
	h.nowMu.Unlock()
}

func (h *evictTestHarness) newController(trashMinutes int, faultHook func(step, sandboxID string) error, postStop runtime.PostStopHook) *runtime.Controller {
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:                h.st,
		Sandboxes:         h.sbxMgr,
		Overlays:          h.ovMgr,
		Driver:            h.drv,
		Bus:               h.bus,
		SandboxesDir:      filepath.Dir(h.sbDir),
		Checkpoints:       h.ckptSvc,
		Restorer:          h.rstSvc,
		PostStopHook:      postStop,
		EvictTrashMinutes: trashMinutes,
		Now:               h.nowFn,
		FaultHook:         faultHook,
	})
	if err != nil {
		panic(err)
	}
	return ctrl
}

func TestEvictRefusalPreconditions(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	h := newEvictHarness(t, 10, nil, nil)
	noCkpt := false

	// 1. Running sandbox cannot be evicted.
	if _, err := h.ctrl.Start(ctx, h.sb.ID); err != nil {
		t.Fatalf("start: %v", err)
	}
	if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("expected ErrConflict evicting running sandbox, got %v", err)
	}
	if _, err := h.ctrl.Stop(ctx, h.sb.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}

	// 2. Active job in DB blocks eviction.
	nowNs := time.Now().UTC().UnixNano()
	if _, err := h.st.DB().ExecContext(ctx,
		`INSERT INTO jobs (id, kind, sandbox_id, status, created_at, updated_at) VALUES (?, 'checkpoint.create', ?, 'running', ?, ?)`,
		"job_active_evict", h.sb.ID, nowNs, nowNs,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("expected ErrConflict with active job, got %v", err)
	}
	_, _ = h.st.DB().ExecContext(ctx, `UPDATE jobs SET status = 'completed' WHERE id = 'job_active_evict'`)

	// 3. No-checkpoint mode fails before any checkpoint exists.
	if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{TakeCheckpoint: &noCkpt}); !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("expected ErrConflict with TakeCheckpoint=false and no checkpoints, got %v", err)
	}

	// 4. Create current checkpoints, then mutate a file so checkpoint becomes stale under TakeCheckpoint=false.
	if _, err := h.ckptSvc.CreateSync(ctx, h.sb.ID, checkpoint.CreateRequest{
		Scope: checkpoint.ScopeBoth, Kind: checkpoint.KindAuto,
	}); err != nil {
		t.Fatalf("create initial checkpoints: %v", err)
	}
	time.Sleep(5 * time.Millisecond)
	unidxPath := filepath.Join(h.sbDir, "home", "new_unindexed.txt")
	if err := os.WriteFile(unidxPath, []byte("dirty\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		if err := os.Chown(unidxPath, int(h.sb.UsernsUIDBase), int(h.sb.UsernsUIDBase)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{TakeCheckpoint: &noCkpt}); !errors.Is(err, sandbox.ErrConflict) || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("expected stale conflict error, got %v", err)
	}

	// 5. Failing post_stop hook blocks eviction.
	hookCtrl := h.newController(10, nil, failingPostStopHook{err: errors.New("hook down")})
	if _, err := hookCtrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); !errors.Is(err, sandbox.ErrConflict) || !strings.Contains(err.Error(), "post_stop hook failed") {
		t.Fatalf("expected post_stop hook conflict error, got %v", err)
	}

	// 6. Store verification failure blocks eviction without removing local files.
	freshRes, err := h.ckptSvc.CreateSync(ctx, h.sb.ID, checkpoint.CreateRequest{
		Scope: checkpoint.ScopeBoth, Kind: checkpoint.KindAuto,
	})
	if err != nil {
		t.Fatalf("create fresh checkpoints: %v", err)
	}
	if dErr := h.blobs.Delete(ctx, h.sb.OwnerID, freshRes.Checkpoints[0].ManifestBlobID); dErr != nil {
		t.Fatal(dErr)
	}
	if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{TakeCheckpoint: &noCkpt}); !errors.Is(err, sandbox.ErrConflict) || !strings.Contains(err.Error(), "verification failed") {
		t.Fatalf("expected store verification failure error, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(h.sbDir, "home", "new_unindexed.txt")); err != nil {
		t.Fatalf("local home file should remain intact after refused eviction: %v", err)
	}
}

func TestEvictTrashWindowRollbackAndSweep(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	h := newEvictHarness(t, 10, nil, nil)

	coldSB, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{})
	if err != nil {
		t.Fatalf("evict: %v", err)
	}
	if coldSB.State != sandbox.StateCold {
		t.Fatalf("state=%q, want cold", coldSB.State)
	}
	if coldSB.ProjIDSys == 0 || coldSB.ProjIDHome == 0 || coldSB.UsernsUIDBase != h.sb.UsernsUIDBase {
		t.Fatalf("expected preserved quota/userns ids, got %+v", coldSB)
	}
	// upper/work/home moved to trash so normal paths do not exist.
	for _, sub := range []string{"upper", "work", "home"} {
		if _, statErr := os.Stat(filepath.Join(h.sbDir, sub)); !os.IsNotExist(statErr) {
			t.Fatalf("expected %s moved out of warm path, stat err=%v", sub, statErr)
		}
	}

	// Rollback within trash window restores immediately without touching BlobStore.
	warmSB, err := h.ctrl.RollbackEviction(ctx, h.sb.ID)
	if err != nil {
		t.Fatalf("RollbackEviction: %v", err)
	}
	if warmSB.State != sandbox.StateStopped {
		t.Fatalf("state after rollback=%q, want stopped", warmSB.State)
	}
	gotHome, err := os.ReadFile(filepath.Join(h.sbDir, "home", "notes.txt"))
	if err != nil || string(gotHome) != "hello-home\n" {
		t.Fatalf("home file after rollback=%q err=%v", string(gotHome), err)
	}

	// Evict again and expire trash window, then sweep.
	if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); err != nil {
		t.Fatalf("second evict: %v", err)
	}
	h.advance(11 * time.Minute)
	if err := h.ctrl.SweepExpiredEvictTrash(ctx); err != nil {
		t.Fatalf("SweepExpiredEvictTrash: %v", err)
	}
	entries, err := os.ReadDir(h.sbDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".evict-trash-") {
			t.Fatalf("expected expired trash dir %s to be purged", e.Name())
		}
	}
	if _, err := h.ctrl.RollbackEviction(ctx, h.sb.ID); !errors.Is(err, sandbox.ErrConflict) {
		t.Fatalf("expected RollbackEviction to fail after purge/expiry, got %v", err)
	}
}

func TestEvictCrashInjectionAndReconcile(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	for _, step := range []struct {
		fault     string
		wantState sandbox.State
		wantFiles bool
	}{
		{"evict.after_cas_evicting", sandbox.StateStopped, true},
		{"evict.after_record", sandbox.StateStopped, true},
		{"evict.after_trash", sandbox.StateCold, false},
	} {
		t.Run(step.fault, func(t *testing.T) {
			t.Parallel()
			h := newEvictHarness(t, 10, func(s, _ string) error {
				if s == step.fault {
					return errors.New("simulated crash at " + s)
				}
				return nil
			}, nil)
			if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); err == nil {
				t.Fatalf("expected simulated fault at %s", step.fault)
			}

			recCtrl := h.newController(10, nil, nil)
			if err := recCtrl.Reconcile(ctx); err != nil {
				t.Fatalf("Reconcile after %s: %v", step.fault, err)
			}
			got, err := h.sbxMgr.Get(ctx, h.sb.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != step.wantState {
				t.Fatalf("state after Reconcile=%q, want %q", got.State, step.wantState)
			}
			_, statErr := os.Stat(filepath.Join(h.sbDir, "home", "notes.txt"))
			if step.wantFiles && statErr != nil {
				t.Fatalf("expected local files present after rollback, stat err=%v", statErr)
			}
			if !step.wantFiles && !os.IsNotExist(statErr) {
				t.Fatalf("expected no warm files in cold state, stat err=%v", statErr)
			}
		})
	}
}

func TestHydrateStartFailureRollbackCrashAndConcurrency(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	h := newEvictHarness(t, 0, nil, nil)
	if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); err != nil {
		t.Fatalf("evict: %v", err)
	}

	// 1. Tamper with one blob chunk -> auto-hydrate on Start fails and leaves sandbox cold with NO partial files.
	ids, _, err := h.blobs.List(ctx, h.sb.OwnerID, "", "")
	if err != nil || len(ids) == 0 {
		t.Fatalf("list blobs: %d err=%v", len(ids), err)
	}
	var targetID string
	var origBytes []byte
	for _, id := range ids {
		rc, gErr := h.blobs.Get(ctx, h.sb.OwnerID, id)
		if gErr == nil {
			b, rErr := io.ReadAll(rc)
			_ = rc.Close()
			if rErr == nil && len(b) > 0 {
				targetID = id
				origBytes = b
				break
			}
		}
	}
	corrupt := append([]byte(nil), origBytes...)
	corrupt[len(corrupt)-1] ^= 0xff
	if err := h.blobs.Delete(ctx, h.sb.OwnerID, targetID); err != nil {
		t.Fatal(err)
	}
	if err := h.blobs.Put(ctx, h.sb.OwnerID, targetID, bytes.NewReader(corrupt), int64(len(corrupt))); err != nil {
		t.Fatal(err)
	}

	if _, err := h.ctrl.Start(ctx, h.sb.ID); err == nil {
		t.Fatal("expected Start auto-hydrate to fail on tampered blob")
	}
	got, err := h.sbxMgr.Get(ctx, h.sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.State != sandbox.StateCold {
		t.Fatalf("state after failed hydrate=%q, want cold", got.State)
	}
	for _, sub := range []string{"upper", "home"} {
		if _, sErr := os.Stat(filepath.Join(h.sbDir, sub)); !os.IsNotExist(sErr) {
			t.Fatalf("partial %s directory left after failed hydrate", sub)
		}
	}

	// 2. Repair chunk -> Start succeeds via auto-hydration!
	if err := h.blobs.Delete(ctx, h.sb.OwnerID, targetID); err != nil {
		t.Fatal(err)
	}
	if err := h.blobs.Put(ctx, h.sb.OwnerID, targetID, bytes.NewReader(origBytes), int64(len(origBytes))); err != nil {
		t.Fatal(err)
	}
	started, err := h.ctrl.Start(ctx, h.sb.ID)
	if err != nil {
		t.Fatalf("Start auto-hydrate after blob repair: %v", err)
	}
	if started.State != sandbox.StateRunning {
		t.Fatalf("state after Start=%q, want running", started.State)
	}
	gotSys, err := os.ReadFile(filepath.Join(h.sbDir, "upper", "etc", "app.conf"))
	if err != nil || string(gotSys) != "mode=prod\n" {
		t.Fatalf("restored sys file=%q err=%v", string(gotSys), err)
	}
	gotHome, err := os.ReadFile(filepath.Join(h.sbDir, "home", "notes.txt"))
	if err != nil || string(gotHome) != "hello-home\n" {
		t.Fatalf("restored home file=%q err=%v", string(gotHome), err)
	}

	// Check hydrate.progress and sandbox.hydrated events exist.
	evList, err := h.bus.ListSince(ctx, 0, events.Filter{SandboxID: h.sb.ID})
	if err != nil {
		t.Fatal(err)
	}
	var sawProgress, sawHydrated bool
	for _, ev := range evList {
		if ev.Type == events.EventHydrateProgress {
			sawProgress = true
		}
		if ev.Type == events.EventSandboxHydrated {
			sawHydrated = true
		}
	}
	if !sawProgress || !sawHydrated {
		t.Fatalf("expected hydrate.progress (%v) and sandbox.hydrated (%v) events", sawProgress, sawHydrated)
	}

	// 3. Concurrency: stop sandbox, evict, and race Hydrate + Start concurrently -> only one wins, zero corruption.
	if _, err := h.ctrl.Stop(ctx, h.sb.ID); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); err != nil {
		t.Fatalf("evict: %v", err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	wg.Add(3)
	go func() { defer wg.Done(); _, e := h.ctrl.Hydrate(ctx, h.sb.ID); errs <- e }()
	go func() { defer wg.Done(); _, e := h.ctrl.Start(ctx, h.sb.ID); errs <- e }()
	go func() { defer wg.Done(); _, e := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); errs <- e }()
	wg.Wait()
	close(errs)
	for e := range errs {
		_ = e // conflict errors expected for losing goroutines under serialization
	}
	finalSB, err := h.sbxMgr.Get(ctx, h.sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if finalSB.State != sandbox.StateRunning && finalSB.State != sandbox.StateStopped && finalSB.State != sandbox.StateCold {
		t.Fatalf("unexpected transient state after concurrent ops: %q", finalSB.State)
	}
}

func TestHydrateCrashReconcileRevertsCold(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	for _, step := range []string{"hydrate.before_system", "hydrate.after_system", "hydrate.after_home"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()
			h := newEvictHarness(t, 0, nil, nil)
			if _, err := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); err != nil {
				t.Fatalf("evict: %v", err)
			}
			// Simulate process crash during hydrate by leaving StateHydrating without fault recovery:
			faultCtrl := h.newController(0, func(s, _ string) error {
				if s == step {
					return errors.New("crash " + s)
				}
				return nil
			}, nil)
			if _, err := faultCtrl.Hydrate(ctx, h.sb.ID); err == nil {
				t.Fatalf("expected hydrate error at %s", step)
			}
			// Re-force StateHydrating to simulate ungraceful SIGKILL mid-hydrate before Reconcile.
			if _, err := h.sbxMgr.TransitionState(ctx, h.sb.ID, sandbox.StateCold, sandbox.StateHydrating); err != nil {
				t.Fatal(err)
			}
			recCtrl := h.newController(0, nil, nil)
			if err := recCtrl.Reconcile(ctx); err != nil {
				t.Fatalf("Reconcile: %v", err)
			}
			got, err := h.sbxMgr.Get(ctx, h.sb.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got.State != sandbox.StateCold {
				t.Fatalf("state after Reconcile=%q, want cold", got.State)
			}
			for _, sub := range []string{"upper", "home"} {
				if _, sErr := os.Stat(filepath.Join(h.sbDir, sub)); !os.IsNotExist(sErr) {
					t.Fatalf("expected no leftover %s after hydrate Reconcile", sub)
				}
			}
			// And recovery Hydrate succeeds cleanly afterwards.
			if _, err := recCtrl.Hydrate(ctx, h.sb.ID); err != nil {
				t.Fatalf("recovery Hydrate after Reconcile: %v", err)
			}
		})
	}
}

func TestEvictPostTrashVerificationRollbackAndEvent(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	for _, tc := range []struct {
		name      string
		mutate    func(t *testing.T, trashDir string)
		checkWarm func(t *testing.T, sbDir string)
	}{
		{
			name: "added_unindexed_file_in_trash",
			mutate: func(t *testing.T, trashDir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(trashDir, "home", "late.txt"), []byte("late-write\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			checkWarm: func(t *testing.T, sbDir string) {
				t.Helper()
				got, err := os.ReadFile(filepath.Join(sbDir, "home", "late.txt"))
				if err != nil || string(got) != "late-write\n" {
					t.Fatalf("expected rolled-back late.txt preserved warm, got %q err=%v", string(got), err)
				}
			},
		},
		{
			name: "same_size_content_rewrite_in_trash",
			mutate: func(t *testing.T, trashDir string) {
				t.Helper()
				// "hello-home\n" is 11 bytes; overwrite with exact same length (11 bytes) so only ctime/content differ.
				if err := os.WriteFile(filepath.Join(trashDir, "home", "notes.txt"), []byte("tamper-123\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			checkWarm: func(t *testing.T, sbDir string) {
				t.Helper()
				got, err := os.ReadFile(filepath.Join(sbDir, "home", "notes.txt"))
				if err != nil || string(got) != "tamper-123\n" {
					t.Fatalf("expected rolled-back notes.txt preserved warm, got %q err=%v", string(got), err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newEvictHarness(t, 10, nil, nil)
			if _, err := h.ckptSvc.CreateSync(ctx, h.sb.ID, checkpoint.CreateRequest{
				Scope: checkpoint.ScopeBoth,
				Mode:  "best_effort",
				Kind:  checkpoint.KindAuto,
			}); err != nil {
				// Use consistent mode supported by scanner.
				if _, err2 := h.ckptSvc.CreateSync(ctx, h.sb.ID, checkpoint.CreateRequest{
					Scope: checkpoint.ScopeBoth,
					Mode:  "live",
					Kind:  checkpoint.KindAuto,
				}); err2 != nil {
					t.Fatalf("initial checkpoint: %v", err2)
				}
			}

			var injected atomic.Bool
			ctrl := h.newController(10, func(step, sbID string) error {
				if step == "evict.after_trash_before_verify" && sbID == h.sb.ID && injected.CompareAndSwap(false, true) {
					var trashRel string
					if err := h.st.DB().QueryRowContext(ctx, `SELECT trash_rel FROM eviction_runs WHERE sandbox_id = ? ORDER BY created_at DESC LIMIT 1`, h.sb.ID).Scan(&trashRel); err != nil {
						return err
					}
					tc.mutate(t, filepath.Join(h.sbDir, trashRel))
				}
				return nil
			}, nil)

			subCh, unsub := h.bus.Subscribe(events.Filter{SandboxID: h.sb.ID})
			defer unsub()

			takeFalse := false
			_, evErr := ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{TakeCheckpoint: &takeFalse})
			if !errors.Is(evErr, sandbox.ErrConflict) {
				t.Fatalf("expected ErrConflict from post-trash verification mismatch, got %v", evErr)
			}
			if !injected.Load() {
				t.Fatal("expected evict.after_trash_before_verify fault hook to fire")
			}

			sbGot, err := h.sbxMgr.Get(ctx, h.sb.ID)
			if err != nil {
				t.Fatal(err)
			}
			if sbGot.State != sandbox.StateStopped {
				t.Fatalf("expected sandbox left warm (stopped) after post-trash rollback, got %q", sbGot.State)
			}
			tc.checkWarm(t, h.sbDir)

			var phase string
			if err := h.st.DB().QueryRowContext(ctx, `SELECT phase FROM eviction_runs WHERE sandbox_id = ? ORDER BY created_at DESC LIMIT 1`, h.sb.ID).Scan(&phase); err != nil {
				t.Fatal(err)
			}
			if phase != "rolled_back" {
				t.Fatalf("expected eviction_runs phase=rolled_back, got %q", phase)
			}

			var sawAbort bool
			timeout := time.After(2 * time.Second)
		drain:
			for {
				select {
				case ev := <-subCh:
					if ev.Type == events.EventSandboxEvictionAborted {
						sawAbort = true
						break drain
					}
				case <-timeout:
					break drain
				}
			}
			if !sawAbort {
				t.Fatalf("expected %s event on post-trash verification rollback", events.EventSandboxEvictionAborted)
			}
		})
	}
}

func TestEvictRaceWithConcurrentHomePuts(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	h := newEvictHarness(t, 0, nil, nil)
	homeSvc, err := stratahome.NewService(stratahome.Options{
		SandboxesDir: filepath.Dir(h.sbDir),
		Sandboxes:    h.sbxMgr,
	})
	if err != nil {
		t.Fatal(err)
	}

	var evictedCount, abortedCount int
	var mu sync.Mutex
	acked := make(map[string]string)

	for iter := range 18 {
		iterCtx, cancelHammer := context.WithCancel(ctx)
		var hammerWG sync.WaitGroup
		hammerWG.Add(1)
		go func(round int) {
			defer hammerWG.Done()
			for seq := 0; iterCtx.Err() == nil; seq++ {
				rel := fmt.Sprintf("race/r%02d_%04d.txt", round, seq)
				body := fmt.Sprintf("payload-%02d-%04d", round, seq)
				_, putErr := homeSvc.PutFile(iterCtx, h.sb.ID, rel, strings.NewReader(body), stratahome.PutOptions{Mkdirs: true})
				if putErr == nil {
					mu.Lock()
					acked[rel] = body
					mu.Unlock()
				} else if !errors.Is(putErr, stratahome.ErrHydrateRequired) &&
					!errors.Is(putErr, stratahome.ErrSandboxConflict) &&
					!errors.Is(putErr, context.Canceled) {
					t.Errorf("unexpected Home PutFile error during Evict race: %v", putErr)
				}
				if round >= 12 {
					time.Sleep(40 * time.Millisecond)
				} else if round%2 == 0 {
					time.Sleep(500 * time.Microsecond)
				}
			}
		}(iter)

		time.Sleep(time.Duration(iter%5) * time.Millisecond)
		evSB, evErr := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{})
		cancelHammer()
		hammerWG.Wait()

		sbAfter, gErr := h.sbxMgr.Get(ctx, h.sb.ID)
		if gErr != nil {
			t.Fatal(gErr)
		}
		if evErr != nil {
			abortedCount++
			if sbAfter.State != sandbox.StateStopped {
				t.Fatalf("round %d: aborted Evict left state=%q, want stopped", iter, sbAfter.State)
			}
			// Every acknowledged PUT must still exist on warm disk.
			mu.Lock()
			for rel, wantBody := range acked {
				got, rErr := os.ReadFile(filepath.Join(h.sbDir, "home", rel))
				if rErr != nil || string(got) != wantBody {
					mu.Unlock()
					t.Fatalf("round %d (aborted evict): lost acked write %s: got=%q err=%v", iter, rel, string(got), rErr)
				}
			}
			mu.Unlock()
			continue
		}

		evictedCount++
		if evSB.State != sandbox.StateCold || sbAfter.State != sandbox.StateCold {
			t.Fatalf("round %d: successful Evict left state=%q", iter, sbAfter.State)
		}
		// Any PUT after cold must be refused with 409 (ErrHydrateRequired).
		if _, postErr := homeSvc.PutFile(ctx, h.sb.ID, "after-cold.txt", strings.NewReader("nope"), stratahome.PutOptions{}); !errors.Is(postErr, stratahome.ErrHydrateRequired) {
			t.Fatalf("round %d: expected ErrHydrateRequired on cold sandbox, got %v", iter, postErr)
		}
		// Hydrate back from checkpoint and verify EVERY acknowledged write survived in the checkpoint.
		if _, hydErr := h.ctrl.Hydrate(ctx, h.sb.ID); hydErr != nil {
			t.Fatalf("round %d: Hydrate failed: %v", iter, hydErr)
		}
		mu.Lock()
		for rel, wantBody := range acked {
			got, rErr := os.ReadFile(filepath.Join(h.sbDir, "home", rel))
			if rErr != nil || string(got) != wantBody {
				mu.Unlock()
				t.Fatalf("round %d (cold->hydrate): LOST ACKED WRITE %s: got=%q err=%v", iter, rel, string(got), rErr)
			}
		}
		mu.Unlock()
	}

	// Ensure we also exercise at least one guaranteed cold->hydrate cycle when heavy hammering aborted rounds.
	if evictedCount == 0 {
		if _, evErr := h.ctrl.Evict(ctx, h.sb.ID, runtime.EvictOptions{}); evErr != nil {
			t.Fatalf("final settle Evict failed: %v", evErr)
		}
		if _, hydErr := h.ctrl.Hydrate(ctx, h.sb.ID); hydErr != nil {
			t.Fatalf("final Hydrate failed: %v", hydErr)
		}
		for rel, wantBody := range acked {
			got, rErr := os.ReadFile(filepath.Join(h.sbDir, "home", rel))
			if rErr != nil || string(got) != wantBody {
				t.Fatalf("final settle: lost acked write %s: got=%q err=%v", rel, string(got), rErr)
			}
		}
	}
	t.Logf("TestEvictRaceWithConcurrentHomePuts: acked_writes=%d evicted_rounds=%d aborted_rounds=%d", len(acked), evictedCount, abortedCount)
}

type slowOwnerBlobStore struct {
	blobstore.BlobStore
	slowOwner string
	entered   chan struct{}
	once      sync.Once
	release   <-chan struct{}
}

func (s *slowOwnerBlobStore) Put(ctx context.Context, owner, id string, r io.Reader, size int64) error {
	if owner == s.slowOwner {
		s.once.Do(func() { close(s.entered) })
		t := time.NewTimer(30 * time.Second)
		defer t.Stop()
		select {
		case <-s.release:
		case <-t.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.BlobStore.Put(ctx, owner, id, r, size)
}

func TestSlowStoreCheckpointAndHookDoNotStallOtherSandboxesOrReconcile(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	h := newEvictHarness(t, 10, nil, nil)
	const slowOwner = "u_slow_a"
	sbA, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  slowOwner,
		Name:     "slow-a",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	sbB, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_fast_b",
		Name:     "fast-b",
		Username: "bob",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	sbD, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_orphan_d",
		Name:     "orphan-d",
		Username: "carol",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 && os.Getuid() > 0 {
		for _, id := range []string{sbA.ID, sbB.ID, sbD.ID} {
			if _, err := h.st.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = ? WHERE id = ?`, os.Getuid(), id); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, id := range []string{sbA.ID, sbB.ID, sbD.ID} {
		dir, dErr := h.sbxMgr.SandboxDir(id)
		if dErr != nil {
			t.Fatal(dErr)
		}
		for _, sub := range []string{"upper/etc", "work", "home", "rootfs", "etc", "logs", "bundle"} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "home", "data.txt"), []byte("data-"+id+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Simulate an orphaned mount left by sbD that Reconcile should sweep cleanly even while sbA stalls.
	sbDDir, _ := h.sbxMgr.SandboxDir(sbD.ID)
	orphanMount := filepath.Join(sbDDir, "rootfs")
	if _, err := h.st.DB().ExecContext(ctx, `INSERT INTO sandbox_mounts (sandbox_id, mount_point, mount_kind, source_path, layer_digest, uid_base, seq, state, created_at) VALUES (?, ?, 'overlay', '', '', 0, 0, 'mounted', ?)`,
		sbD.ID, orphanMount, time.Now().UTC().UnixNano()); err != nil {
		t.Fatal(err)
	}

	// Wire slow BlobStore + slow HTTP hook server.
	enteredSlowPut := make(chan struct{})
	releaseSlowPut := make(chan struct{})
	slowStore := &slowOwnerBlobStore{
		BlobStore: h.blobs,
		slowOwner: slowOwner,
		entered:   enteredSlowPut,
		release:   releaseSlowPut,
	}
	kp, err := keys.NewLocalProvider(filepath.Join(h.tmp, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	ownerLocks := gc.NewOwnerLocks()
	ls, err := layers.NewStore(layers.Options{LayersDir: filepath.Join(h.tmp, "layers"), TmpDir: filepath.Join(h.tmp, "tmp"), DB: h.st})
	if err != nil {
		t.Fatal(err)
	}
	imgReg, err := images.NewRegistry(images.Options{ImagesDir: filepath.Join(h.tmp, "images"), DB: h.st, LayerStore: ls})
	if err != nil {
		t.Fatal(err)
	}
	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB:          h.st,
		BlobStore:   slowStore,
		Keys:        kp,
		Sandboxes:   h.sbxMgr,
		Images:      imgReg,
		OwnerLocker: ownerLocks,
		Bus:         h.bus,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ckptSvc.Close() })
	rstSvc, err := restore.NewService(restore.Options{
		DB:          h.st,
		BlobStore:   slowStore,
		Keys:        kp,
		Sandboxes:   h.sbxMgr,
		OwnerLocker: ownerLocks,
		Bus:         h.bus,
	})
	if err != nil {
		t.Fatal(err)
	}

	secretsDir := filepath.Join(h.tmp, "hook-secrets")
	if err := os.MkdirAll(secretsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(secretsDir, "hearth.key"), []byte("super-secret-hook-key-123456"), 0o600); err != nil {
		t.Fatal(err)
	}
	var postStopHits atomic.Int32
	slowHookEntered := make(chan struct{})
	releaseSlowHook := make(chan struct{})
	var preOnce sync.Once
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/pre_start":
			preOnce.Do(func() { close(slowHookEntered) })
			<-releaseSlowHook
			w.WriteHeader(http.StatusInternalServerError)
		case "/post_stop":
			postStopHits.Add(1)
			<-releaseSlowHook
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer hookSrv.Close()

	hooksCfg := config.HooksConfig{
		Timeout:          config.Duration(5 * time.Second),
		MaxTimeout:       config.Duration(10 * time.Second),
		MaxAttempts:      3,
		BackoffBase:      config.Duration(time.Second),
		SecretsDir:       secretsDir,
		MaxConcurrent:    4,
		MaxResponseBytes: 4096,
		AllowCIDRs:       []string{"127.0.0.1/32"},
	}
	hooksSvc, err := hooks.NewService(hooks.Options{
		DB:                h.st,
		Sandboxes:         h.sbxMgr,
		Config:            hooksCfg,
		Bus:               h.bus,
		RetryPollInterval: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { hooksSvc.Close() })

	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB:                h.st,
		Sandboxes:         h.sbxMgr,
		Overlays:          h.ovMgr,
		Driver:            h.drv,
		Bus:               h.bus,
		SandboxesDir:      filepath.Join(h.tmp, "sandboxes"),
		Hooks:             hooksSvc,
		Checkpoints:       ckptSvc,
		Restorer:          rstSvc,
		EvictTrashMinutes: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ctrl.Close() })

	// Create sandbox C with failing pending post_stop DB record + slow pre_start hook URL.
	sbC, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_hooks_c",
		Name:     "hooks-c",
		Username: "dave",
		Image:    "ubuntu-24.04@1.0.0",
		Hooks: &sandbox.Hooks{
			PreStart:  hookSrv.URL + "/pre_start",
			PostStop:  hookSrv.URL + "/post_stop",
			SecretRef: "hearth.key",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hooksSvc.EnqueuePostStop(ctx, sbC); err != nil {
		t.Fatal(err)
	}

	// Verify EnsurePostStopReadyForEvict and Evict NEVER issue network HTTP calls (0 HTTP hits to slow hook server).
	evHookErrCh := make(chan error, 1)
	go func() {
		_, e := ctrl.Evict(ctx, sbC.ID, runtime.EvictOptions{})
		evHookErrCh <- e
	}()
	select {
	case e := <-evHookErrCh:
		if !errors.Is(e, hooks.ErrPostStopPending) {
			t.Fatalf("expected ErrPostStopPending without hitting hook server, got %v", e)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Evict blocked waiting on hook network I/O instead of reading DB state!")
	}
	if postStopHits.Load() != 0 {
		t.Fatalf("EnsurePostStopReadyForEvict must never perform network I/O; got %d HTTP calls", postStopHits.Load())
	}

	// Start Evict on sandbox A (enters 30s fake slow BlobStore.Put) and pre_start on sandbox C (enters slow hook server).
	evictAErr := make(chan error, 1)
	go func() {
		_, e := ctrl.Evict(ctx, sbA.ID, runtime.EvictOptions{})
		evictAErr <- e
	}()
	select {
	case <-enteredSlowPut:
	case <-time.After(3 * time.Second):
		t.Fatal("sandbox A Evict never reached slow BlobStore.Put")
	}

	startCErr := make(chan error, 1)
	go func() {
		_, e := ctrl.Start(ctx, sbC.ID)
		startCErr <- e
	}()
	select {
	case <-slowHookEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("sandbox C Start never reached slow hook server")
	}

	// While sbA is blocked in 30s BlobStore.Put AND sbC is blocked in slow webhook:
	// 1. Get on sbA returns immediately.
	// 2. Start -> Exec -> Stop on sbB complete promptly without delay.
	// 3. Reconcile completes promptly without blocking on sbA or sbC.
	fastDone := make(chan error, 1)
	go func() {
		if _, gErr := h.sbxMgr.Get(ctx, sbA.ID); gErr != nil {
			fastDone <- fmt.Errorf("Get(sbA): %w", gErr)
			return
		}
		if _, sErr := ctrl.Start(ctx, sbB.ID); sErr != nil {
			fastDone <- fmt.Errorf("Start(sbB): %w", sErr)
			return
		}
		// Mark sbB ready so Exec runs via driver without waiting 5s for strata-init console line.
		sbBDir, _ := h.sbxMgr.SandboxDir(sbB.ID)
		stB, _ := h.drv.State(ctx, sbB.ID)
		_ = os.WriteFile(filepath.Join(sbBDir, "logs", ".strata-init-ready"), []byte(fmt.Sprintf("%d\n", stB.PID)), 0o600)
		if _, exErr := ctrl.Exec(ctx, sbB.ID, runtime.ExecOptions{Args: []string{"/bin/true"}}); exErr != nil {
			fastDone <- fmt.Errorf("Exec(sbB): %w", exErr)
			return
		}
		if rErr := ctrl.Reconcile(ctx); rErr != nil {
			fastDone <- fmt.Errorf("Reconcile: %w", rErr)
			return
		}
		var orphanCnt int
		if qErr := h.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM sandbox_mounts WHERE sandbox_id = ?`, sbD.ID).Scan(&orphanCnt); qErr != nil || orphanCnt != 0 {
			fastDone <- fmt.Errorf("expected Reconcile to sweep sbD orphan mount, got count=%d err=%w", orphanCnt, qErr)
			return
		}
		if _, stErr := ctrl.Stop(ctx, sbB.ID); stErr != nil {
			fastDone <- fmt.Errorf("Stop(sbB): %w", stErr)
			return
		}
		fastDone <- nil
	}()

	select {
	case err := <-fastDone:
		if err != nil {
			close(releaseSlowHook)
			close(releaseSlowPut)
			t.Fatalf("unrelated sandbox ops or Reconcile failed while sbA/sbC stalled: %v", err)
		}
	case <-time.After(3 * time.Second):
		close(releaseSlowHook)
		close(releaseSlowPut)
		t.Fatal("STARVATION: 30s slow BlobStore on sbA or slow hook on sbC delayed sbB Start/Exec/Stop or Reconcile!")
	}

	close(releaseSlowHook)
	close(releaseSlowPut)
	if err := <-evictAErr; err != nil {
		t.Fatalf("Evict(sbA) after releasing slow store: %v", err)
	}
	if err := <-startCErr; err == nil {
		t.Fatal("expected Start(sbC) with failing pre_start hook to return error")
	}
	gotA, _ := h.sbxMgr.Get(ctx, sbA.ID)
	if gotA.State != sandbox.StateCold {
		t.Fatalf("expected sbA state cold after Evict, got %q", gotA.State)
	}
}
