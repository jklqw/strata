package clone_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/chunker"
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
	"github.com/jklqw/strata/internal/snapshot"
	"github.com/jklqw/strata/internal/store"
)

type countingBlobStore struct {
	blobstore.BlobStore
	mu   sync.Mutex
	puts []string
}

func (c *countingBlobStore) Put(ctx context.Context, ownerID, blobID string, r io.Reader, size int64) error {
	c.mu.Lock()
	c.puts = append(c.puts, blobID)
	c.mu.Unlock()
	return c.BlobStore.Put(ctx, ownerID, blobID, r, size)
}

func (c *countingBlobStore) resetPuts() {
	c.mu.Lock()
	c.puts = nil
	c.mu.Unlock()
}

func (c *countingBlobStore) putCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.puts)
}

type fakeCapChecker struct {
	err error
}

func (f *fakeCapChecker) CheckAdmission(_ context.Context, _ sandbox.Limits) error {
	return f.err
}

type cloneHarness struct {
	root        string
	cfg         *config.Config
	db          *store.Store
	blobs       *countingBlobStore
	keys        keys.KeyProvider
	sealer      *crypto.Sealer
	sbxMgr      *sandbox.Manager
	ownerLocks  *gc.OwnerLocks
	ckptSvc     *checkpoint.Service
	restoreSvc  *restore.Service
	gcSvc       *gc.Service
	cloneSvc    *clone.Service
	ctrl        *runtime.Controller
	bus         *events.Bus
	runner      *jobs.Runner
	capChecker  *fakeCapChecker
	advanceTime func(time.Duration)
	nowFn       func() time.Time
	faultHook   func(phase, jobID string) error
}

type noopDriver struct{}

func (d *noopDriver) Name() string                                        { return "noop" }
func (d *noopDriver) Binary() string                                      { return "/bin/true" }
func (d *noopDriver) RootDir() string                                     { return "" }
func (d *noopDriver) Create(context.Context, runtime.CreateOptions) error { return nil }
func (d *noopDriver) Start(context.Context, string) error                 { return nil }
func (d *noopDriver) Kill(context.Context, string, syscall.Signal) error  { return nil }
func (d *noopDriver) Delete(context.Context, string, bool) error          { return nil }
func (d *noopDriver) State(context.Context, string) (*runtime.ContainerState, error) {
	return &runtime.ContainerState{Status: runtime.StatusStopped}, nil
}
func (d *noopDriver) List(context.Context) ([]runtime.ContainerState, error) { return nil, nil }
func (d *noopDriver) Exec(context.Context, runtime.ExecOptions) (runtime.ExecResult, error) {
	return runtime.ExecResult{}, nil
}

func newCloneHarness(t *testing.T) *cloneHarness {
	t.Helper()
	ctx := context.Background()
	root := t.TempDir()
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", root).Run()
	})

	masterPath := filepath.Join(root, "master.key")
	var rawKey [keys.KeySize]byte
	if _, err := rand.Read(rawKey[:]); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(masterPath, rawKey[:], 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(masterPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.DataDir = root
	cfg.Quota.Mode = "soft-du"
	cfg.Keys.Local.MasterKeyFile = masterPath
	cfg.BlobStore.LocalFS.Path = filepath.Join(root, "blobs")
	cfg.Limits.Max.MemoryMB = 4096
	for _, d := range []string{cfg.LayersDir(), cfg.ImagesDir(), cfg.SandboxesDir(), cfg.TmpDir(), cfg.BlobStore.LocalFS.Path} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	st, err := store.Open(ctx, cfg.DBPath())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	ls, err := layers.NewStore(layers.Options{LayersDir: cfg.LayersDir(), TmpDir: cfg.TmpDir(), DB: st})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{ImagesDir: cfg.ImagesDir(), LayerStore: ls, DB: st})
	if err != nil {
		t.Fatal(err)
	}
	stage, err := ls.NewStage("base")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage.DiffDir, "etc_os-release"), []byte("Ubuntu 24.04\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseLayer, err := ls.Seal(ctx, stage, layers.SealInput{
		Name: "ubuntu-24.04", Version: "1.0.1", Kind: layers.KindBase,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name: "ubuntu-24.04", Version: "1.0.1", LayerDigests: []string{baseLayer.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	localBlobs, err := blobstore.NewLocalFS(cfg.BlobStore.LocalFS.Path)
	if err != nil {
		t.Fatal(err)
	}
	cBlobs := &countingBlobStore{BlobStore: localBlobs}

	bus := events.NewBus(st, 500)
	sbxMgr, err := sandbox.NewManager(sandbox.Options{Config: cfg, DB: st, Registry: reg, Bus: bus})
	if err != nil {
		t.Fatal(err)
	}
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: st, Bus: bus, Workers: 2})
	if err != nil {
		t.Fatal(err)
	}

	ownerLocks := gc.NewOwnerLocks()
	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB:          st,
		BlobStore:   cBlobs,
		Keys:        kp,
		Sandboxes:   sbxMgr,
		Images:      reg,
		OwnerLocker: ownerLocks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
		ChunkConfig: chunker.Config{MinSize: 4096, AvgSize: 16384, MaxSize: 65536},
		ZstdLevel:   3,
		Parallelism: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ckptSvc.Close() })
	ckptSvc.RegisterJobHandlers(runner)

	restoreSvc, err := restore.NewService(restore.Options{
		DB:          st,
		BlobStore:   cBlobs,
		Keys:        kp,
		Sandboxes:   sbxMgr,
		OwnerLocker: ownerLocks,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
		Parallelism: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	restoreSvc.RegisterJobHandlers(runner)

	var mu sync.Mutex
	curNow := time.Date(2026, 12, 13, 14, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}
	advanceTime := func(d time.Duration) {
		mu.Lock()
		curNow = curNow.Add(d)
		mu.Unlock()
	}

	gcSvc, err := gc.NewService(gc.Options{
		DB:                    st,
		BlobStore:             cBlobs,
		OwnerLocks:            ownerLocks,
		Bus:                   bus,
		Grace:                 24 * time.Hour,
		MinReferencedFraction: 0.05,
		BatchSize:             64,
		Now:                   nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	h := &cloneHarness{
		root:        root,
		cfg:         cfg,
		db:          st,
		blobs:       cBlobs,
		keys:        kp,
		sbxMgr:      sbxMgr,
		ownerLocks:  ownerLocks,
		ckptSvc:     ckptSvc,
		restoreSvc:  restoreSvc,
		gcSvc:       gcSvc,
		bus:         bus,
		runner:      runner,
		capChecker:  &fakeCapChecker{},
		advanceTime: advanceTime,
		nowFn:       nowFn,
	}
	h.sealer, _ = crypto.NewSealer(crypto.WithCipher(crypto.CipherXChaCha20Poly1305))

	h.cloneSvc, err = clone.NewService(clone.Options{
		DB:          st,
		Config:      cfg,
		BlobStore:   cBlobs,
		Keys:        kp,
		Sandboxes:   sbxMgr,
		OwnerLocker: ownerLocks,
		Capacity:    h.capChecker,
		Bus:         bus,
		Runner:      runner,
		Cipher:      crypto.CipherXChaCha20Poly1305,
		Now:         nowFn,
		FaultHook: func(phase, jobID string) error {
			if h.faultHook != nil {
				return h.faultHook(phase, jobID)
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	h.cloneSvc.RegisterJobHandlers(runner)

	ovMgr, err := overlay.NewManager(overlay.Options{Registry: reg, DB: st})
	if err != nil {
		t.Fatal(err)
	}
	h.ctrl, err = runtime.NewController(runtime.ControllerOptions{
		DB:           st,
		Sandboxes:    sbxMgr,
		Overlays:     ovMgr,
		Driver:       &noopDriver{},
		Bus:          bus,
		SandboxesDir: cfg.SandboxesDir(),
		Checkpoints:  ckptSvc,
		Restorer:     restoreSvc,
		CloneHandler: h.cloneSvc.HandleAction,
		Now:          nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.ctrl.Close() })

	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(runner.Close)

	return h
}

func seedSandboxTreeAndCheckpoint(t *testing.T, h *cloneHarness, owner, name string) (*sandbox.Sandbox, checkpoint.CreateResult) {
	t.Helper()
	ctx := context.Background()
	sb, err := h.sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  owner,
		Name:     name,
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		Hooks: &sandbox.Hooks{
			PreStart:  "https://hearth.example/pre",
			PostStop:  "https://hearth.example/post",
			SecretRef: "src-secret.key",
		},
	})
	if err != nil {
		t.Fatalf("create source sandbox: %v", err)
	}
	// Unprivileged unit tests create files as host euid (<200000); use uid_base=0 for scanning.
	if _, uErr := h.db.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = 0 WHERE id = ?`, sb.ID); uErr != nil {
		t.Fatal(uErr)
	}
	sb.UsernsUIDBase = 0
	sbDir, err := h.sbxMgr.SandboxDir(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	// Populate large unique content in system upper and home so multiple CDC chunks exist.
	var sysPayload, homePayload bytes.Buffer
	for i := range 256 {
		sysPayload.WriteByte(byte((i * 17) ^ 0x5a))
		homePayload.WriteByte(byte((i * 29) ^ 0xa5))
	}
	bigSys := bytes.Repeat(sysPayload.Bytes(), 200)   // ~51 KiB
	bigHome := bytes.Repeat(homePayload.Bytes(), 200) // ~51 KiB

	if err := os.MkdirAll(filepath.Join(sbDir, "upper", "usr", "local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "upper", "usr", "local", "bin", "tool"), bigSys, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sbDir, "home", "data.bin"), bigHome, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("data.bin", filepath.Join(sbDir, "home", "link.bin")); err != nil {
		t.Fatal(err)
	}

	res, err := h.ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{
		Scope: checkpoint.ScopeBoth,
		Mode:  snapshot.ModeBestEffort,
		Label: "v1",
	})
	if err != nil {
		t.Fatalf("CreateSync checkpoint: %v", err)
	}
	return sb, res
}

func findScopeCheckpoint(t *testing.T, ckpts []checkpoint.Checkpoint, scope manifest.ScopeKind) checkpoint.Checkpoint {
	t.Helper()
	for _, c := range ckpts {
		if c.Scope == scope {
			return c
		}
	}
	t.Fatalf("missing checkpoint with scope %s", scope)
	return checkpoint.Checkpoint{}
}

func TestCloneManifestResealWatermarkIsolationAndZeroDataCopy(t *testing.T) {
	ctx := context.Background()
	h := newCloneHarness(t)
	srcSB, ckptRes := seedSandboxTreeAndCheckpoint(t, h, "u_alice", "src-box")
	srcSys := findScopeCheckpoint(t, ckptRes.Checkpoints, manifest.ScopeSystem)
	srcHome := findScopeCheckpoint(t, ckptRes.Checkpoints, manifest.ScopeHome)

	h.blobs.resetPuts()
	res, err := h.cloneSvc.CloneSync(ctx, srcSB.ID, clone.Request{
		Name: "clone-box",
	})
	if err != nil {
		t.Fatalf("CloneSync: %v", err)
	}
	clonedSB := res.Sandbox
	if clonedSB.State != sandbox.StateCold {
		t.Fatalf("cloned sandbox state = %s, want cold", clonedSB.State)
	}
	if clonedSB.ID == srcSB.ID || clonedSB.ProjIDSys == srcSB.ProjIDSys || clonedSB.UsernsUIDBase == srcSB.UsernsUIDBase {
		t.Fatalf("cloned sandbox reused source ID/UIDBase/projID: src=%+v clone=%+v", srcSB, clonedSB)
	}
	if clonedSB.IPAddr != "" && clonedSB.IPAddr == srcSB.IPAddr {
		t.Fatalf("cloned sandbox reused source IPAddr %q", srcSB.IPAddr)
	}
	// Hooks MUST NOT be copied from source sandbox by default!
	if clonedSB.Hooks.PreStart != "" || clonedSB.Hooks.PostStop != "" || clonedSB.Hooks.SecretRef != "" {
		t.Fatalf("cloned sandbox inherited source hooks: %+v", clonedSB.Hooks)
	}
	// Only manifest stream chunks + root blobs should have been uploaded (2 scopes * (1 stream + 1 root) = 4), never data chunks!
	if gotPuts := h.blobs.putCount(); gotPuts > 4 {
		t.Fatalf("expected <=4 manifest-only BlobStore puts (reusing %d data chunks), got %d", res.DataChunksReused, gotPuts)
	}
	if res.DataChunksReused == 0 {
		t.Fatalf("expected data chunks reused > 0")
	}

	// Verify re-sealed manifest headers, entries, chunk lists, cloned_from provenance, tamper & wrong-owner rejection.
	manKey, err := h.keys.GetOwnerKey(ctx, srcSB.OwnerID, keys.PurposeManifest, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer manKey.Zeroize()
	wrongKey, err := h.keys.GetOwnerKey(ctx, "u_eve", keys.PurposeManifest, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer wrongKey.Zeroize()

	clonedCkpts, err := h.ckptSvc.List(ctx, clonedSB.ID, "")
	if err != nil || len(clonedCkpts) != 2 {
		t.Fatalf("expected 2 cloned checkpoints, got len=%d err=%v", len(clonedCkpts), err)
	}
	for _, cc := range clonedCkpts {
		if cc.Seq != 1 || cc.ParentManifestHash != "" {
			t.Fatalf("cloned checkpoint %s seq=%d parent=%q, want seq=1 empty parent", cc.ID, cc.Seq, cc.ParentManifestHash)
		}
		rc, gErr := h.blobs.Get(ctx, clonedSB.OwnerID, cc.ManifestBlobID)
		if gErr != nil {
			t.Fatal(gErr)
		}
		sealedRoot, rErr := io.ReadAll(rc)
		_ = rc.Close()
		if rErr != nil {
			t.Fatal(rErr)
		}
		root, _, oErr := manifest.OpenRoot(h.sealer, manKey, clonedSB.OwnerID, clonedSB.ID, cc.Scope, cc.ManifestBlobID, cc.ManifestSHA256, sealedRoot)
		if oErr != nil {
			t.Fatalf("OpenRoot cloned %s failed: %v", cc.ID, oErr)
		}
		if root.ClonedFrom == nil || root.ClonedFrom.SourceSandboxID != srcSB.ID {
			t.Fatalf("cloned Root missing ClonedFrom provenance: %+v", root.ClonedFrom)
		}
		if root.Kind == manifest.ScopeSystem {
			if root.ClonedFrom.SourceCheckpointID != srcSys.ID || root.TreeSummaryHash != srcSys.TreeSummaryHash {
				t.Fatalf("system summary/provenance mismatch: got=%+v wantSrc=%+v", root, srcSys)
			}
		} else {
			if root.ClonedFrom.SourceCheckpointID != srcHome.ID || root.TreeSummaryHash != srcHome.TreeSummaryHash {
				t.Fatalf("home summary/provenance mismatch: got=%+v wantSrc=%+v", root, srcHome)
			}
		}
		// Wrong owner MUST fail OpenRoot.
		if _, _, wErr := manifest.OpenRoot(h.sealer, wrongKey, "u_eve", clonedSB.ID, cc.Scope, cc.ManifestBlobID, cc.ManifestSHA256, sealedRoot); wErr == nil {
			t.Fatalf("wrong owner unexpectedly opened cloned root")
		}
		// Opening with source sandbox_id MUST fail OpenRoot (re-seal binds clone sandbox_id).
		if _, _, sErr := manifest.OpenRoot(h.sealer, manKey, clonedSB.OwnerID, srcSB.ID, cc.Scope, cc.ManifestBlobID, cc.ManifestSHA256, sealedRoot); sErr == nil {
			t.Fatalf("opening cloned root under source sandbox_id unexpectedly succeeded")
		}
		// Tampered root blob MUST fail AEAD.
		tampered := append([]byte(nil), sealedRoot...)
		tampered[len(tampered)-1] ^= 0xff
		if _, _, tErr := manifest.OpenRoot(h.sealer, manKey, clonedSB.OwnerID, clonedSB.ID, cc.Scope, cc.ManifestBlobID, cc.ManifestSHA256, tampered); tErr == nil {
			t.Fatalf("tampered cloned root unexpectedly succeeded")
		}
	}

	// Watermark isolation: set source sandbox watermark to seq 9, confirm clone watermark stays independent at seq 1!
	wmStore, err := manifest.NewWatermarkStore(h.db)
	if err != nil {
		t.Fatal(err)
	}
	if err := wmStore.VerifyAndAdvance(ctx, srcSB.ID, srcSB.OwnerID, manifest.ScopeSystem, 9, srcSys.ManifestSHA256, "", false, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ctrl.Hydrate(ctx, clonedSB.ID); err != nil {
		t.Fatalf("Hydrate cold clone failed despite source watermark=9: %v", err)
	}
	// Cloned file materialized cleanly in home/.
	clonedDir, _ := h.sbxMgr.SandboxDir(clonedSB.ID)
	linkTarget, err := os.Readlink(filepath.Join(clonedDir, "home", "link.bin"))
	if err != nil || linkTarget != "data.bin" {
		t.Fatalf("cloned symlink missing/mismatched: target=%q err=%v", linkTarget, err)
	}
}

func TestCloneCrossOwnerMissingChunksRetentionGCAndCrashRecovery(t *testing.T) {
	ctx := context.Background()
	h := newCloneHarness(t)
	srcSB, ckptRes := seedSandboxTreeAndCheckpoint(t, h, "u_alice", "src-gc")
	srcSys := findScopeCheckpoint(t, ckptRes.Checkpoints, manifest.ScopeSystem)
	srcHome := findScopeCheckpoint(t, ckptRes.Checkpoints, manifest.ScopeHome)

	// 1. Cross-owner clone MUST be refused before allocating anything.
	if _, err := h.cloneSvc.CloneSync(ctx, srcSB.ID, clone.Request{
		OwnerID: "u_bob",
		Name:    "stolen",
	}); !errors.Is(err, clone.ErrCrossOwnerClone) {
		t.Fatalf("cross-owner clone = %v, want ErrCrossOwnerClone", err)
	}

	// 2. Username immutability check & admission capacity check.
	if _, err := h.cloneSvc.CloneSync(ctx, srcSB.ID, clone.Request{
		Name:     "bad-user",
		Username: "bob",
	}); !errors.Is(err, clone.ErrInvalidRequest) {
		t.Fatalf("mismatch username clone = %v, want ErrInvalidRequest", err)
	}
	h.capChecker.err = clone.ErrCapacityExceeded
	if _, err := h.cloneSvc.CloneSync(ctx, srcSB.ID, clone.Request{
		Name: "over-cap",
	}); !errors.Is(err, clone.ErrCapacityExceeded) {
		t.Fatalf("capacity exceeded clone = %v, want ErrCapacityExceeded", err)
	}
	h.capChecker.err = nil

	// 3. Single-scope (--no-home) clone hydrates cleanly into cold -> warm!
	noHome := false
	noHomeRes, err := h.cloneSvc.CloneSync(ctx, srcSB.ID, clone.Request{
		Name:        "sys-only-clone",
		IncludeHome: &noHome,
	})
	if err != nil {
		t.Fatalf("no-home clone failed: %v", err)
	}
	if noHomeRes.HomeCheckpointID != "" || noHomeRes.SystemCheckpointID == "" {
		t.Fatalf("expected only system checkpoint on --no-home clone: %+v", noHomeRes)
	}
	if _, err := h.ctrl.Hydrate(ctx, noHomeRes.Sandbox.ID); err != nil {
		t.Fatalf("Hydrate --no-home clone failed: %v", err)
	}

	// 4. Pause mid-clone via FaultHook at clone.after_reseal_sys: verify source checkpoint deletion is BLOCKED while clone runs!
	var delErrDuringClone error
	h.faultHook = func(phase, jobID string) error {
		if phase == "clone.after_reseal_sys" {
			// Concurrent checkpoint deletion of source checkpoint MUST fail because clone pinned checkpoint_references!
			delErrDuringClone = h.ckptSvc.DeleteCheckpoint(ctx, srcSB.ID, srcSys.ID, checkpoint.DeleteOptions{Force: true, Actor: "test", Reason: "manual"})
		}
		return nil
	}
	resB, err := h.cloneSvc.CloneSync(ctx, srcSB.ID, clone.Request{Name: "independent-b"})
	h.faultHook = nil
	if err != nil {
		t.Fatalf("CloneSync independent-b: %v", err)
	}
	if !errors.Is(delErrDuringClone, checkpoint.ErrConflict) {
		t.Fatalf("expected source checkpoint deletion blocked during active clone, got %v", delErrDuringClone)
	}

	// 5. After clone commits: delete BOTH source checkpoints AND purge source sandbox A, create & delete an unrelated
	// orphan chunk for GC, run GC past 24h grace -> B's chunks MUST survive and B STILL hydrates cleanly!
	for _, cid := range []string{srcSys.ID, srcHome.ID} {
		if err := h.ckptSvc.DeleteCheckpoint(ctx, srcSB.ID, cid, checkpoint.DeleteOptions{Force: true, Actor: "test", Reason: "manual"}); err != nil {
			t.Fatalf("delete source checkpoint %s after clone commit failed: %v", cid, err)
		}
	}
	if _, err := h.sbxMgr.Delete(ctx, srcSB.ID, true); err != nil {
		t.Fatalf("purge source sandbox A failed: %v", err)
	}
	orphanID := strings.Repeat("aa", 32)
	orphanBody := []byte("orphan-blob")
	if err := h.blobs.Put(ctx, "u_alice", orphanID, bytes.NewReader(orphanBody), int64(len(orphanBody))); err != nil {
		t.Fatal(err)
	}
	// Mark orphan unreferenced -> advance 25h -> Sweep.
	if _, err := h.gcSvc.Run(ctx, gc.RunRequest{OwnerID: "u_alice", Force: true}); err != nil {
		t.Fatal(err)
	}
	h.advanceTime(25 * time.Hour)
	gcRep, err := h.gcSvc.Run(ctx, gc.RunRequest{OwnerID: "u_alice", Force: true})
	if err != nil {
		t.Fatalf("GC sweep after deleting source: %v", err)
	}
	if len(gcRep.Owners) == 0 || gcRep.Owners[0].DeletedCount < 1 {
		t.Fatalf("expected unreferenced orphan + old source manifest chunks deleted by GC (>=1), got %+v", gcRep)
	}
	// Verify clone B STILL hydrates & contains materialized files untouched!
	if _, err := h.ctrl.Hydrate(ctx, resB.Sandbox.ID); err != nil {
		t.Fatalf("Hydrate clone B after source purge + GC failed: %v", err)
	}
	bDir, _ := h.sbxMgr.SandboxDir(resB.Sandbox.ID)
	if _, err := os.Stat(filepath.Join(bDir, "home", "data.bin")); err != nil {
		ents, _ := os.ReadDir(filepath.Join(bDir, "home"))
		uEnts, _ := os.ReadDir(filepath.Join(bDir, "upper"))
		t.Fatalf("clone B home file missing after GC + hydrate: %v (home=%v upper=%v)", err, ents, uEnts)
	}

	// 6. Fault injection / crash recovery across clone phases leaves ZERO half-created sandbox or temp refs.
	for _, crashPhase := range []string{"clone.after_ref", "clone.after_alloc", "clone.after_reseal_sys", "clone.after_reseal_home"} {
		t.Run("crash_"+crashPhase, func(t *testing.T) {
			h.faultHook = func(phase, _ string) error {
				if phase == crashPhase {
					return errors.New("injected crash")
				}
				return nil
			}
			_, err := h.cloneSvc.CloneSync(ctx, resB.Sandbox.ID, clone.Request{Name: "crashed-" + crashPhase})
			h.faultHook = nil
			if err == nil {
				t.Fatalf("expected failure on injected crash at %s", crashPhase)
			}
			// Must NOT leave a sandbox row with that name.
			list, _ := h.sbxMgr.List(ctx, sandbox.ListFilter{OwnerID: "u_alice"})
			for _, sb := range list {
				if sb.Name == "crashed-"+crashPhase {
					t.Fatalf("half-created sandbox %s leaked after crash at %s", sb.Name, crashPhase)
				}
			}
		})
	}
	if err := h.cloneSvc.Reconcile(ctx); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	// 7. Missing chunk in store fails cleanly before creating target sandbox.
	var anyRefChunk string
	err = h.db.DB().QueryRowContext(ctx, `SELECT chunk_id FROM chunk_refs WHERE owner_id = 'u_alice' AND checkpoint_id = ? LIMIT 1`, resB.SystemCheckpointID).Scan(&anyRefChunk)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.blobs.Delete(ctx, "u_alice", anyRefChunk); err != nil {
		t.Fatal(err)
	}
	beforeList, _ := h.sbxMgr.List(ctx, sandbox.ListFilter{OwnerID: "u_alice"})
	if _, err := h.cloneSvc.CloneSync(ctx, resB.Sandbox.ID, clone.Request{Name: "missing-chunk-clone"}); !errors.Is(err, clone.ErrCheckpointMissing) {
		t.Fatalf("clone with missing chunk = %v, want ErrCheckpointMissing", err)
	}
	afterList, _ := h.sbxMgr.List(ctx, sandbox.ListFilter{OwnerID: "u_alice"})
	if len(afterList) != len(beforeList) {
		t.Fatalf("sandbox count changed on missing chunk failure: before=%d after=%d", len(beforeList), len(afterList))
	}
}

func TestCloneHTTPIdempotencyKeyAndAsyncJob(t *testing.T) {
	ctx := context.Background()
	h := newCloneHarness(t)
	srcSB, _ := seedSandboxTreeAndCheckpoint(t, h, "u_http", "http-src")

	mux := http.NewServeMux()
	sandbox.RegisterRoutes(mux, sandbox.HandlerOptions{
		Manager:          h.sbxMgr,
		LifecycleHandler: h.ctrl.HandleLifecycle,
	})
	jobs.RegisterRoutes(mux, h.runner)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	body := `{"name":"http-clone","checkpoint_id":""}`
	doClone := func(key, payload string) (int, clone.JobAcceptedResponse) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/v1/sandboxes/"+srcSB.ID+":clone", strings.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out clone.JobAcceptedResponse
		if resp.StatusCode == http.StatusAccepted {
			_ = json.NewDecoder(resp.Body).Decode(&out)
		}
		return resp.StatusCode, out
	}

	c1, r1 := doClone("idem-k1", body)
	if c1 != http.StatusAccepted || r1.JobID == "" {
		t.Fatalf("POST :clone status=%d out=%+v", c1, r1)
	}
	c2, r2 := doClone("idem-k1", body)
	if c2 != http.StatusAccepted || r2.JobID != r1.JobID {
		t.Fatalf("idempotent replay status=%d job=%s want=%s", c2, r2.JobID, r1.JobID)
	}
	// Different body with same idempotency key MUST return 409 Conflict!
	c3, _ := doClone("idem-k1", `{"name":"http-clone-other"}`)
	if c3 != http.StatusConflict {
		t.Fatalf("different body same Idempotency-Key status=%d, want 409", c3)
	}

	// Poll async job until completed.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		j, err := h.runner.Get(ctx, r1.JobID)
		if err == nil && j.Status == jobs.StatusCompleted {
			return
		}
		if err == nil && j.Status == jobs.StatusFailed {
			t.Fatalf("clone job failed: %s", j.ErrorMsg)
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("clone job did not complete in time")
}
