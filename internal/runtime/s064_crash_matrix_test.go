package runtime_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/clone"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/gc"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/overlay"
	"github.com/jklqw/strata/internal/restore"
	"github.com/jklqw/strata/internal/runtime"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

type crashMatrixEnv struct {
	t        *testing.T
	tmp      string
	cfg      *config.Config
	st       *store.Store
	bus      *events.Bus
	blobs    *blobstore.LocalFS
	sbxMgr   *sandbox.Manager
	ovMgr    *overlay.Manager
	drv      runtime.Driver
	runner   *jobs.Runner
	ckptSvc  *checkpoint.Service
	rstSvc   *restore.Service
	cloneSvc *clone.Service
	gcSvc    *gc.Service
	ctrl     *runtime.Controller

	nowMu sync.Mutex
	now   time.Time

	ckptFault  atomic.Value // string
	rstFault   atomic.Value // string
	cloneFault atomic.Value // string
	gcFault    atomic.Value // string
	rtFault    atomic.Value // string
}

var errInjectedCrash = errors.New("injected crash point")

func newCrashMatrixEnv(t *testing.T) *crashMatrixEnv {
	t.Helper()
	ctx := t.Context()
	tmp := t.TempDir()

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Runtime.Driver = runtime.DriverCrun
	cfg.Runtime.Root = filepath.Join(tmp, "rt")
	cfg.Checkpoint.EvictTrashMinutes = 10
	cfg.GC.Grace = config.Duration(time.Hour)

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

	bus := events.NewBus(st, 128)
	ovMgr, err := overlay.NewManager(overlay.Options{DB: st, Registry: reg, Ops: &stubMountOps{}})
	if err != nil {
		t.Fatal(err)
	}
	sbxMgr, err := sandbox.NewManager(sandbox.Options{Config: cfg, DB: st, Registry: reg, Bus: bus})
	if err != nil {
		t.Fatal(err)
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
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: st, Bus: bus, Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)

	env := &crashMatrixEnv{
		t:      t,
		tmp:    tmp,
		cfg:    cfg,
		st:     st,
		bus:    bus,
		blobs:  blobs,
		sbxMgr: sbxMgr,
		ovMgr:  ovMgr,
		runner: runner,
		now:    time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC),
	}
	env.ckptFault.Store("")
	env.rstFault.Store("")
	env.cloneFault.Store("")
	env.gcFault.Store("")
	env.rtFault.Store("")

	ownerLocks := gc.NewOwnerLocks()
	env.ckptSvc, err = checkpoint.NewService(checkpoint.Options{
		DB:          st,
		BlobStore:   blobs,
		Keys:        kp,
		Sandboxes:   sbxMgr,
		Images:      reg,
		OwnerLocker: ownerLocks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
		FaultHook: func(phase, _ string) error {
			if target, _ := env.ckptFault.Load().(string); target != "" && target == phase {
				env.ckptFault.Store("")
				return fmt.Errorf("%w: checkpoint.%s", errInjectedCrash, phase)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.ckptSvc.Close() })

	env.rstSvc, err = restore.NewService(restore.Options{
		DB:          st,
		BlobStore:   blobs,
		Keys:        kp,
		Sandboxes:   sbxMgr,
		OwnerLocker: ownerLocks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
		FaultHook: func(phase, _ string) error {
			if target, _ := env.rstFault.Load().(string); target != "" && target == phase {
				env.rstFault.Store("")
				return fmt.Errorf("%w: restore.%s", errInjectedCrash, phase)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	env.rstSvc.RegisterJobHandlers(runner)
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}

	env.cloneSvc, err = clone.NewService(clone.Options{
		DB:          st,
		Config:      cfg,
		BlobStore:   blobs,
		Keys:        kp,
		Sandboxes:   sbxMgr,
		OwnerLocker: ownerLocks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
		FaultHook: func(phase, _ string) error {
			if target, _ := env.cloneFault.Load().(string); target != "" && target == phase {
				env.cloneFault.Store("")
				return fmt.Errorf("%w: %s", errInjectedCrash, phase)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	env.gcSvc, err = gc.NewService(gc.Options{
		DB:         st,
		BlobStore:  blobs,
		OwnerLocks: ownerLocks,
		Bus:        bus,
		Grace:      time.Hour,
		Now:        env.nowFn,
		FaultHook: func(phase, _ string) error {
			if target, _ := env.gcFault.Load().(string); target != "" && target == phase {
				env.gcFault.Store("")
				return fmt.Errorf("%w: %s", errInjectedCrash, phase)
			}
			return nil
		},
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
	env.drv = &readyFakeDriver{CrunRuncDriver: baseDrv}
	env.ctrl, err = runtime.NewController(runtime.ControllerOptions{
		DB:                st,
		Sandboxes:         sbxMgr,
		Overlays:          ovMgr,
		Driver:            env.drv,
		Bus:               bus,
		SandboxesDir:      cfg.SandboxesDir(),
		Checkpoints:       env.ckptSvc,
		Restorer:          env.rstSvc,
		EvictTrashMinutes: 10,
		Now:               env.nowFn,
		FaultHook: func(step, _ string) error {
			if target, _ := env.rtFault.Load().(string); target != "" && target == step {
				env.rtFault.Store("")
				return fmt.Errorf("%w: %s", errInjectedCrash, step)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func (e *crashMatrixEnv) nowFn() time.Time {
	e.nowMu.Lock()
	defer e.nowMu.Unlock()
	return e.now
}

func (e *crashMatrixEnv) advance(d time.Duration) {
	e.nowMu.Lock()
	e.now = e.now.Add(d)
	e.nowMu.Unlock()
}

func (e *crashMatrixEnv) createWarmSandbox(t *testing.T, owner, name string) (*sandbox.Sandbox, string) {
	t.Helper()
	ctx := t.Context()
	sb, err := e.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  owner,
		Name:     name,
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 && os.Getuid() > 0 {
		if _, err := e.st.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = ? WHERE id = ?`, os.Getuid(), sb.ID); err != nil {
			t.Fatal(err)
		}
		sb, err = e.sbxMgr.Get(ctx, sb.ID)
		if err != nil {
			t.Fatal(err)
		}
	}
	sbDir, err := e.sbxMgr.SandboxDir(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"upper/etc", "work", "home", "rootfs", "etc", "logs"} {
		if err := os.MkdirAll(filepath.Join(sbDir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(sbDir, "upper/etc/app.conf"), []byte("app=v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "home/readme.txt"), []byte("hello-crash-matrix\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return sb, sbDir
}

func (e *crashMatrixEnv) reconcileAndAssertInvariants(t *testing.T, owner string) {
	t.Helper()
	ctx := t.Context()
	if err := e.ckptSvc.Reconcile(ctx); err != nil {
		t.Fatalf("checkpoint reconcile: %v", err)
	}
	if err := e.rstSvc.Reconcile(ctx); err != nil {
		t.Fatalf("restore reconcile: %v", err)
	}
	if err := e.cloneSvc.Reconcile(ctx); err != nil {
		t.Fatalf("clone reconcile: %v", err)
	}
	if err := e.ctrl.Reconcile(ctx); err != nil {
		t.Fatalf("runtime reconcile: %v", err)
	}

	// 1. No orphaned inflight_run_chunks.
	var inflight int
	if err := e.st.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM inflight_run_chunks`).Scan(&inflight); err != nil {
		t.Fatal(err)
	}
	if inflight != 0 {
		t.Fatalf("invariant violation: %d leaked inflight_run_chunks", inflight)
	}

	// 2. No completed checkpoint referencing missing blobs.
	rows, err := e.st.DB().QueryContext(ctx, `SELECT id, owner_id, manifest_blob_id FROM checkpoints WHERE status = 'completed'`)
	if err != nil {
		t.Fatal(err)
	}
	type ckptRow struct{ id, owner, manBlob string }
	var ckpts []ckptRow
	for rows.Next() {
		var r ckptRow
		if err := rows.Scan(&r.id, &r.owner, &r.manBlob); err != nil {
			_ = rows.Close()
			t.Fatal(err)
		}
		ckpts = append(ckpts, r)
	}
	_ = rows.Close()
	for _, r := range ckpts {
		if missing, err := e.blobs.Check(ctx, r.owner, []string{r.manBlob}); err != nil || len(missing) != 0 {
			t.Fatalf("invariant violation: completed checkpoint %s missing manifest blob %s: missing=%v err=%v", r.id, r.manBlob, missing, err)
		}
		cRows, err := e.st.DB().QueryContext(ctx, `SELECT chunk_id FROM chunk_refs WHERE checkpoint_id = ?`, r.id)
		if err != nil {
			t.Fatal(err)
		}
		for cRows.Next() {
			var cid string
			if err := cRows.Scan(&cid); err != nil {
				_ = cRows.Close()
				t.Fatal(err)
			}
			if missing, err := e.blobs.Check(ctx, r.owner, []string{cid}); err != nil || len(missing) != 0 {
				_ = cRows.Close()
				t.Fatalf("invariant violation: checkpoint %s missing chunk %s: missing=%v err=%v", r.id, cid, missing, err)
			}
		}
		_ = cRows.Close()
	}

	// 3. No stale staging directories (.restore-stage*, *.old); advance past evict trash window,
	// run controller Reconcile + GC, and verify no .evict-trash* dirs or GC regressions remain.
	e.advance(2 * time.Hour)
	if err := e.ctrl.Reconcile(ctx); err != nil {
		t.Fatalf("post-trash-window reconcile: %v", err)
	}
	sandboxes, err := e.sbxMgr.List(ctx, sandbox.ListFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, sb := range sandboxes {
		dir, err := e.sbxMgr.SandboxDir(sb.ID)
		if err != nil {
			t.Fatal(err)
		}
		ents, _ := os.ReadDir(dir)
		for _, ent := range ents {
			name := ent.Name()
			if strings.HasPrefix(name, ".restore-stage") || strings.HasSuffix(name, ".old") || strings.HasPrefix(name, ".evict-trash") {
				t.Fatalf("invariant violation: sandbox %s leaked staging/trash dir %s", sb.ID, name)
			}
		}
		switch sb.State {
		case sandbox.StateStopped:
			if _, err := os.Stat(filepath.Join(dir, "upper")); err != nil {
				t.Fatalf("invariant violation: warm sandbox %s missing upper dir: %v", sb.ID, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "home")); err != nil {
				t.Fatalf("invariant violation: warm sandbox %s missing home dir: %v", sb.ID, err)
			}
		case sandbox.StateCold:
			for _, sc := range []manifest.ScopeKind{manifest.ScopeSystem, manifest.ScopeHome} {
				var cnt int
				if err := e.st.DB().QueryRowContext(ctx,
					`SELECT COUNT(*) FROM checkpoints WHERE sandbox_id = ? AND scope = ? AND status = 'completed'`,
					sb.ID, string(sc),
				).Scan(&cnt); err != nil {
					t.Fatal(err)
				}
				if cnt == 0 {
					t.Fatalf("invariant violation: cold sandbox %s missing durable %s checkpoint", sb.ID, sc)
				}
			}
		}
	}

	// 4. Run GC and re-verify every completed checkpoint remains intact.
	if _, err := e.gcSvc.Run(ctx, gc.RunRequest{OwnerID: owner, Force: true, Actor: "s064-test"}); err != nil {
		t.Fatalf("gc run after reconcile: %v", err)
	}
	for _, r := range ckpts {
		if missing, err := e.blobs.Check(ctx, r.owner, []string{r.manBlob}); err != nil || len(missing) != 0 {
			t.Fatalf("invariant violation: GC deleted manifest blob %s of surviving checkpoint %s: missing=%v err=%v", r.manBlob, r.id, missing, err)
		}
	}
}

func TestS064UnifiedCrashPointMatrix(t *testing.T) {
	ctx := t.Context()

	t.Run("checkpoint_phases", func(t *testing.T) {
		phases := []string{checkpoint.PhaseScan, checkpoint.PhaseUpload, checkpoint.PhaseManifestUpload, checkpoint.PhaseCommit}
		for _, ph := range phases {
			t.Run(ph, func(t *testing.T) {
				env := newCrashMatrixEnv(t)
				sb, _ := env.createWarmSandbox(t, "u_ckpt_"+ph, "sbx-1")
				env.ckptFault.Store(ph)
				_, err := env.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "both", Kind: checkpoint.KindManual})
				if !errors.Is(err, errInjectedCrash) {
					t.Fatalf("expected injected crash at %s, got %v", ph, err)
				}
				env.reconcileAndAssertInvariants(t, sb.OwnerID)
			})
		}
	})

	t.Run("restore_phases", func(t *testing.T) {
		phases := []string{restore.PhaseVerify, restore.PhaseMaterialize, restore.PhaseSwap, restore.PhaseCleanup}
		for _, ph := range phases {
			t.Run(ph, func(t *testing.T) {
				env := newCrashMatrixEnv(t)
				sb, sbDir := env.createWarmSandbox(t, "u_rst_"+ph, "sbx-1")
				res, err := env.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "both", Kind: checkpoint.KindManual})
				if err != nil {
					t.Fatal(err)
				}
				homeCkptID := ""
				for _, cp := range res.Checkpoints {
					if cp.Scope == manifest.ScopeHome {
						homeCkptID = cp.ID
					}
				}
				if err := os.WriteFile(filepath.Join(sbDir, "home/readme.txt"), []byte("mutated\n"), 0o644); err != nil {
					t.Fatal(err)
				}
				env.rstFault.Store(ph)
				rj, err := env.rstSvc.RestoreAsync(ctx, sb.ID, homeCkptID, restore.Request{}, "")
				if err != nil {
					t.Fatal(err)
				}
				waitTerminal(t, env.runner, rj.ID)
				env.reconcileAndAssertInvariants(t, sb.OwnerID)
				got, err := os.ReadFile(filepath.Join(sbDir, "home/readme.txt"))
				if err != nil {
					t.Fatal(err)
				}
				if ph != restore.PhaseCleanup {
					if string(got) != "mutated\n" {
						t.Fatalf("expected pre-swap content preserved on %s crash, got %q", ph, string(got))
					}
				} else {
					if string(got) != "hello-crash-matrix\n" {
						t.Fatalf("expected post-swap restored content on %s crash, got %q", ph, string(got))
					}
				}
			})
		}
	})

	t.Run("evict_and_hydrate_phases", func(t *testing.T) {
		steps := []struct {
			kind string
			step string
		}{
			{"evict", "evict.after_cas_evicting"},
			{"evict", "evict.after_record"},
			{"evict", "evict.after_trash_before_verify"},
			{"evict", "evict.after_trash"},
			{"hydrate", "hydrate.before_system"},
			{"hydrate", "hydrate.after_system"},
			{"hydrate", "hydrate.after_home"},
		}
		for _, tc := range steps {
			t.Run(tc.step, func(t *testing.T) {
				env := newCrashMatrixEnv(t)
				sb, _ := env.createWarmSandbox(t, "u_ev_"+strings.ReplaceAll(tc.step, ".", "_"), "sbx-1")
				if _, err := env.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "both", Kind: checkpoint.KindManual}); err != nil {
					t.Fatal(err)
				}
				if tc.kind == "hydrate" {
					if _, err := env.ctrl.Evict(ctx, sb.ID, runtime.EvictOptions{}); err != nil {
						t.Fatalf("pre-evict: %v", err)
					}
				}
				env.rtFault.Store(tc.step)
				if tc.kind == "evict" {
					_, err := env.ctrl.Evict(ctx, sb.ID, runtime.EvictOptions{})
					if !errors.Is(err, errInjectedCrash) {
						t.Fatalf("expected crash at %s, got %v", tc.step, err)
					}
				} else {
					_, err := env.ctrl.Hydrate(ctx, sb.ID)
					if !errors.Is(err, errInjectedCrash) {
						t.Fatalf("expected crash at %s, got %v", tc.step, err)
					}
				}
				env.reconcileAndAssertInvariants(t, sb.OwnerID)
				cur, err := env.sbxMgr.Get(ctx, sb.ID)
				if err != nil {
					t.Fatal(err)
				}
				if cur.State == sandbox.StateCold {
					if _, err := env.ctrl.Hydrate(ctx, sb.ID); err != nil {
						t.Fatalf("hydrate recovery after %s failed: %v", tc.step, err)
					}
				}
				sbDir, _ := env.sbxMgr.SandboxDir(sb.ID)
				got, err := os.ReadFile(filepath.Join(sbDir, "home/readme.txt"))
				if err != nil || string(got) != "hello-crash-matrix\n" {
					t.Fatalf("post-recovery home mismatch: %q err=%v", string(got), err)
				}
			})
		}
	})

	t.Run("clone_phases", func(t *testing.T) {
		steps := []string{"clone.after_ref", "clone.after_alloc", "clone.after_reseal_sys", "clone.after_reseal_home", "clone.after_commit"}
		for _, step := range steps {
			t.Run(step, func(t *testing.T) {
				env := newCrashMatrixEnv(t)
				sb, _ := env.createWarmSandbox(t, "u_cl_"+strings.ReplaceAll(step, ".", "_"), "src")
				res, err := env.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "both", Kind: checkpoint.KindManual})
				if err != nil {
					t.Fatal(err)
				}
				sysCkptID := ""
				for _, cp := range res.Checkpoints {
					if cp.Scope == manifest.ScopeSystem {
						sysCkptID = cp.ID
					}
				}
				env.cloneFault.Store(step)
				_, err = env.cloneSvc.CloneSync(ctx, sb.ID, clone.Request{
					Name:         "dst",
					CheckpointID: sysCkptID,
				})
				if !errors.Is(err, errInjectedCrash) {
					t.Fatalf("expected crash at %s, got %v", step, err)
				}
				env.reconcileAndAssertInvariants(t, sb.OwnerID)

				list, err := env.sbxMgr.List(ctx, sandbox.ListFilter{OwnerID: sb.OwnerID})
				if err != nil {
					t.Fatal(err)
				}
				if step == "clone.after_commit" {
					if len(list) != 2 {
						t.Fatalf("expected 2 sandboxes after post-commit crash, got %d", len(list))
					}
				} else if len(list) != 1 {
					t.Fatalf("expected half-created clone rolled back at %s, got %d sandboxes", step, len(list))
				}
			})
		}
	})

	t.Run("retention_and_gc_phases", func(t *testing.T) {
		env := newCrashMatrixEnv(t)
		sb, _ := env.createWarmSandbox(t, "u_ret_gc", "sbx-1")
		c1, err := env.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Kind: checkpoint.KindAuto})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := env.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Kind: checkpoint.KindAuto}); err != nil {
			t.Fatal(err)
		}
		if _, err := env.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Kind: checkpoint.KindAuto}); err != nil {
			t.Fatal(err)
		}
		env.ckptFault.Store(checkpoint.PhaseDeleteMarked)
		err = env.ckptSvc.DeleteCheckpoint(ctx, sb.ID, c1.Checkpoints[0].ID, checkpoint.DeleteOptions{Reason: "manual", Actor: "test"})
		if !errors.Is(err, errInjectedCrash) {
			t.Fatalf("expected crash at retention delete_marked, got %v", err)
		}
		env.reconcileAndAssertInvariants(t, sb.OwnerID)
		if _, gErr := env.ckptSvc.Get(ctx, sb.ID, c1.Checkpoints[0].ID); !errors.Is(gErr, checkpoint.ErrNotFound) {
			t.Fatalf("expected half-deleted checkpoint finished by Reconcile, got %v", gErr)
		}

		// Also crash during GC sweep.
		env.advance(2 * time.Hour)
		env.gcFault.Store("gc_sweep")
		if _, err := env.gcSvc.Run(ctx, gc.RunRequest{OwnerID: sb.OwnerID, Force: true, Actor: "test"}); !errors.Is(err, errInjectedCrash) {
			t.Fatalf("expected crash at gc_sweep, got %v", err)
		}
		env.reconcileAndAssertInvariants(t, sb.OwnerID)
	})
}

func waitTerminal(t *testing.T, r *jobs.Runner, jobID string) jobs.Job {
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
