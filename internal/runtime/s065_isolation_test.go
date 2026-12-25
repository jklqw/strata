package runtime_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/clone"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/diff"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/gc"
	"github.com/jklqw/strata/internal/hooks"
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
	"github.com/jklqw/strata/internal/usage"
)

func TestS065EndToEndKeyVersionRotation(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Runtime.Driver = runtime.DriverCrun
	cfg.Runtime.Root = filepath.Join(tmp, "rt")
	cfg.GC.Grace = config.Duration(time.Hour)

	blobsDir := filepath.Join(tmp, "blobs")
	for _, d := range []string{cfg.LayersDir(), cfg.ImagesDir(), cfg.SandboxesDir(), cfg.TmpDir(), cfg.Runtime.Root, blobsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	st, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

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
	_ = os.MkdirAll(filepath.Join(stg.DiffDir, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(stg.DiffDir, "etc/os-release"), []byte("ID=ubuntu\n"), 0o644)
	baseMeta, err := ls.Seal(ctx, stg, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := images.NewRegistry(images.Options{ImagesDir: cfg.ImagesDir(), LayerStore: ls, DB: st})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(ctx, images.RegisterInput{Name: "ubuntu-24.04", Version: "1.0.0", LayerDigests: []string{baseMeta.Digest}}); err != nil {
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

	var masterRaw [keys.KeySize]byte
	_, _ = rand.Read(masterRaw[:])
	keyFile := filepath.Join(tmp, "master.key")
	_ = os.WriteFile(keyFile, masterRaw[:], 0o600)
	lp, err := keys.NewLocalProvider(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lp.Close() }()

	blobs, err := blobstore.NewLocalFS(blobsDir)
	if err != nil {
		t.Fatal(err)
	}
	runner, err := jobs.NewRunner(jobs.RunnerOptions{Store: st, Bus: bus, Workers: 2})
	if err != nil {
		t.Fatal(err)
	}
	ownerLocks := gc.NewOwnerLocks()
	ckptSvc, err := checkpoint.NewService(checkpoint.Options{
		DB: st, BlobStore: blobs, Keys: lp, Sandboxes: sbxMgr, Images: reg,
		OwnerLocker: ownerLocks, Bus: bus, Runner: runner, Cipher: crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ckptSvc.Close() }()

	rstSvc, err := restore.NewService(restore.Options{
		DB: st, BlobStore: blobs, Keys: lp, Sandboxes: sbxMgr,
		OwnerLocker: ownerLocks, Bus: bus, Runner: runner, Cipher: crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}
	rstSvc.RegisterJobHandlers(runner)
	if err := runner.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer runner.Close()

	cloneSvc, err := clone.NewService(clone.Options{
		DB: st, Config: cfg, BlobStore: blobs, Keys: lp, Sandboxes: sbxMgr,
		OwnerLocker: ownerLocks, Bus: bus, Runner: runner, Cipher: crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}
	diffSvc, err := diff.NewService(diff.Options{
		DB: st, BlobStore: blobs, Keys: lp, Sandboxes: sbxMgr, Images: reg,
		OwnerLocker: ownerLocks, Cipher: crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}

	fakeBin := writeFakeRuntimeScript(t, tmp, filepath.Join(tmp, "argv.log"), filepath.Join(tmp, "sleep.pid"))
	baseDrv, _ := runtime.NewCrunRuncDriver(runtime.CrunRuncOptions{Driver: runtime.DriverCrun, Binary: fakeBin, RootDir: cfg.Runtime.Root})
	ctrl, err := runtime.NewController(runtime.ControllerOptions{
		DB: st, Sandboxes: sbxMgr, Overlays: ovMgr, Driver: &readyFakeDriver{CrunRuncDriver: baseDrv},
		Bus: bus, SandboxesDir: cfg.SandboxesDir(), Checkpoints: ckptSvc, Restorer: rstSvc,
	})
	if err != nil {
		t.Fatal(err)
	}

	sb, err := sbxMgr.Create(ctx, sandbox.CreateRequest{OwnerID: "u_rot", Name: "rot-box", Username: "alice", Image: "ubuntu-24.04@1.0.0"})
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 && os.Getuid() > 0 {
		_, _ = st.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = ? WHERE id = ?`, os.Getuid(), sb.ID)
		sb, _ = sbxMgr.Get(ctx, sb.ID)
	}
	sbDir, _ := sbxMgr.SandboxDir(sb.ID)
	for _, sub := range []string{"upper/etc", "work", "home", "rootfs", "etc", "logs"} {
		_ = os.MkdirAll(filepath.Join(sbDir, sub), 0o755)
	}
	_ = os.WriteFile(filepath.Join(sbDir, "upper/etc/app.conf"), []byte("version=1-content\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sbDir, "home/readme.txt"), []byte("home-v1-content\n"), 0o644)

	// 1. Seal checkpoints with KeyVersion = 1.
	resV1, err := ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "both", Kind: checkpoint.KindManual})
	if err != nil {
		t.Fatalf("CreateSync(v1): %v", err)
	}
	var sysV1, homeV1 checkpoint.Checkpoint
	for _, cp := range resV1.Checkpoints {
		if cp.Scope == manifest.ScopeSystem {
			sysV1 = cp
		} else {
			homeV1 = cp
		}
	}
	if kid := mustReadBlobKeyID(t, ctx, blobs, sb.OwnerID, sysV1.ManifestBlobID); !strings.HasPrefix(kid, "loc-v1-") {
		t.Fatalf("expected v1 key_id on sysV1 manifest, got %q", kid)
	}

	// 2. Rotate KeyProvider active version from 1 -> 2!
	if err := lp.SetActiveKeyVersion(2); err != nil {
		t.Fatal(err)
	}

	// 3. VerifyRestorable(v1) still succeeds after rotation.
	if err := ckptSvc.VerifyRestorable(ctx, sb.ID, sysV1.ID); err != nil {
		t.Fatalf("VerifyRestorable(v1 after rotation to v2): %v", err)
	}

	// 4. Diff(v1 vs now) works cleanly after rotation.
	df, err := diffSvc.Diff(ctx, sb.ID, diff.Request{Kind: "home", Against: "checkpoint:" + homeV1.ID, To: "now"})
	if err != nil {
		t.Fatalf("diff v1 vs now after rotation: %v", err)
	}
	if df.Summary.TotalChanges != 0 {
		t.Fatalf("expected 0 diff changes vs v1 home checkpoint after rotation, got %+v", df.Summary)
	}

	// 5. Mutate local file and restore v1 checkpoint while provider serves v2 by default.
	_ = os.WriteFile(filepath.Join(sbDir, "home/readme.txt"), []byte("corrupted-local\n"), 0o644)
	rj, err := rstSvc.RestoreAsync(ctx, sb.ID, homeV1.ID, restore.Request{Force: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	if done := waitTerminal(t, runner, rj.ID); done.Status != jobs.StatusCompleted {
		t.Fatalf("restore v1 after rotation failed: %s (%s)", done.Status, done.ErrorMsg)
	}
	gotHome, _ := os.ReadFile(filepath.Join(sbDir, "home/readme.txt"))
	if string(gotHome) != "home-v1-content\n" {
		t.Fatalf("restored v1 content mismatch: %q", string(gotHome))
	}

	// 6. Clone from v1 source re-seals clone manifest under v2 while reusing v1 data chunks, and hydrates!
	clRes, err := cloneSvc.CloneSync(ctx, sb.ID, clone.Request{Name: "cloned-after-rot", CheckpointID: sysV1.ID})
	if err != nil {
		t.Fatalf("CloneSync from v1 after rotation: %v", err)
	}
	if clRes.DataChunksReused == 0 {
		t.Fatalf("expected reused v1 data chunks during clone")
	}
	if kid := mustReadBlobKeyID(t, ctx, blobs, sb.OwnerID, func() string {
		c, _ := ckptSvc.Get(ctx, clRes.Sandbox.ID, clRes.SystemCheckpointID)
		return c.ManifestBlobID
	}()); !strings.HasPrefix(kid, "loc-v2-") {
		t.Fatalf("expected cloned manifest re-sealed under v2, got %q", kid)
	}
	if _, err := ctrl.Hydrate(ctx, clRes.Sandbox.ID); err != nil {
		t.Fatalf("Hydrate mixed v2-manifest/v1-data clone failed: %v", err)
	}
	clDir, _ := sbxMgr.SandboxDir(clRes.Sandbox.ID)
	gotCloneHome, _ := os.ReadFile(filepath.Join(clDir, "home/readme.txt"))
	if string(gotCloneHome) != "home-v1-content\n" {
		t.Fatalf("hydrated mixed v1/v2 clone content mismatch: %q", string(gotCloneHome))
	}

	// 7. New checkpoint created after rotation seals with loc-v2-.
	resV2, err := ckptSvc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "home", Kind: checkpoint.KindManual})
	if err != nil {
		t.Fatal(err)
	}
	if kid := mustReadBlobKeyID(t, ctx, blobs, sb.OwnerID, resV2.Checkpoints[0].ManifestBlobID); !strings.HasPrefix(kid, "loc-v2-") {
		t.Fatalf("expected new checkpoint sealed under loc-v2-, got %q", kid)
	}

	// 8. Wrong master key / unresolvable key_version fails restore cleanly.
	wrongKeyFile := filepath.Join(tmp, "wrong-master.key")
	wrongMaster := bytes.Repeat([]byte{0x77}, keys.KeySize)
	_ = os.WriteFile(wrongKeyFile, wrongMaster, 0o600)
	wrongLP, _ := keys.NewLocalProvider(wrongKeyFile)
	defer func() { _ = wrongLP.Close() }()
	wrongRunner, _ := jobs.NewRunner(jobs.RunnerOptions{Store: st, Bus: bus, Workers: 1})
	wrongRst, _ := restore.NewService(restore.Options{
		DB: st, BlobStore: blobs, Keys: wrongLP, Sandboxes: sbxMgr,
		OwnerLocker: ownerLocks, Bus: bus, Runner: wrongRunner, Cipher: crypto.CipherXChaCha20Poly1305,
	})
	wrongRst.RegisterJobHandlers(wrongRunner)
	_ = wrongRunner.Start(ctx)
	defer wrongRunner.Close()
	rjWrong, err := wrongRst.RestoreAsync(ctx, sb.ID, resV2.Checkpoints[0].ID, restore.Request{Force: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	if doneWrong := waitTerminal(t, wrongRunner, rjWrong.ID); doneWrong.Status != jobs.StatusFailed {
		t.Fatalf("wrong master key restore should have failed, got %s", doneWrong.Status)
	}
}

func mustReadBlobKeyID(t *testing.T, ctx context.Context, blobs blobstore.BlobStore, ownerID, blobID string) string {
	t.Helper()
	rc, err := blobs.Get(ctx, ownerID, blobID)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	kid, err := crypto.ExtractKeyID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return kid
}

func TestS065CrossOwnerIsolationAndNoSecretLeaks(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()

	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Runtime.Driver = runtime.DriverCrun
	cfg.Runtime.Root = filepath.Join(tmp, "rt")
	cfg.GC.Grace = config.Duration(time.Hour)
	cfg.Hooks.AllowHosts = []string{"127.0.0.1"}
	cfg.Hooks.AllowCIDRs = []string{"127.0.0.1/32"}
	cfg.Hooks.SecretsDir = filepath.Join(tmp, "secrets")

	blobsDir := filepath.Join(tmp, "blobs")
	for _, d := range []string{cfg.LayersDir(), cfg.ImagesDir(), cfg.SandboxesDir(), cfg.TmpDir(), cfg.Runtime.Root, blobsDir, cfg.Hooks.SecretsDir} {
		_ = os.MkdirAll(d, 0o700)
	}

	var logBuf bytes.Buffer
	logMu := &sync.Mutex{}
	logger := slog.New(slog.NewJSONHandler(&syncWriter{mu: logMu, buf: &logBuf}, &slog.HandlerOptions{Level: slog.LevelDebug}))

	st, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	ls, _ := layers.NewStore(layers.Options{LayersDir: cfg.LayersDir(), TmpDir: cfg.TmpDir(), DB: st})
	t.Cleanup(func() {
		_ = filepath.WalkDir(cfg.LayersDir(), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	stg, _ := ls.NewStage("base")
	_ = os.MkdirAll(filepath.Join(stg.DiffDir, "etc"), 0o755)
	_ = os.WriteFile(filepath.Join(stg.DiffDir, "etc/os-release"), []byte("ID=ubuntu\n"), 0o644)
	baseMeta, _ := ls.Seal(ctx, stg, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
	reg, _ := images.NewRegistry(images.Options{ImagesDir: cfg.ImagesDir(), LayerStore: ls, DB: st})
	_, _ = reg.Register(ctx, images.RegisterInput{Name: "ubuntu-24.04", Version: "1.0.0", LayerDigests: []string{baseMeta.Digest}})

	bus := events.NewBus(st, 64)
	sbxMgr, _ := sandbox.NewManager(sandbox.Options{Config: cfg, DB: st, Registry: reg, Bus: bus})

	masterRaw := []byte("MASTER-KEY-FOR-S065-LEAK-CHECK!!")
	keyFile := filepath.Join(tmp, "master.key")
	_ = os.WriteFile(keyFile, masterRaw, 0o600)
	lp, _ := keys.NewLocalProvider(keyFile)
	defer func() { _ = lp.Close() }()

	const hookSecretSentinel = "strata_hook_test_secret_9876543210abcdef"
	hookSecretFile := filepath.Join(cfg.Hooks.SecretsDir, "alice.secret")
	_ = os.WriteFile(hookSecretFile, []byte(hookSecretSentinel), 0o600)

	// Failing hook server on 127.0.0.1 to force hook error logging + audit rows + retries.
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "downstream hook failure", http.StatusInternalServerError)
	}))
	defer hookSrv.Close()

	hooksSvc, err := hooks.NewService(hooks.Options{
		DB: st, Sandboxes: sbxMgr, Config: cfg.Hooks, BridgeCIDR: cfg.Net.CIDR,
		Bus: bus, Logger: logger, DisableBackgroundRetry: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Owner-partitioned BlobStore HTTP backend conformance server + LocalFS check.
	blobs, _ := blobstore.NewLocalFS(blobsDir)
	httpBlobsMu := &sync.Mutex{}
	httpBlobsData := make(map[string]map[string][]byte)
	httpBlobSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		owner := r.Header.Get("X-Strata-Owner")
		if owner == "" {
			http.Error(w, "missing owner", http.StatusBadRequest)
			return
		}
		httpBlobsMu.Lock()
		defer httpBlobsMu.Unlock()
		if httpBlobsData[owner] == nil {
			httpBlobsData[owner] = make(map[string][]byte)
		}
		switch {
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/blobs/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/blobs/")
			b, _ := io.ReadAll(r.Body)
			httpBlobsData[owner][id] = b
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/blobs/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/blobs/")
			b, ok := httpBlobsData[owner][id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(b)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/blobs":
			var ids []string
			for id := range httpBlobsData[owner] {
				ids = append(ids, id)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"ids": ids, "next_cursor": ""})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/blobs/"):
			id := strings.TrimPrefix(r.URL.Path, "/v1/blobs/")
			if _, ok := httpBlobsData[owner][id]; !ok {
				http.NotFound(w, r)
				return
			}
			delete(httpBlobsData[owner], id)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer httpBlobSrv.Close()

	blobTokFile := filepath.Join(tmp, "blob.token")
	_ = os.WriteFile(blobTokFile, []byte("blob-test-token\n"), 0o600)
	httpBlobs, err := blobstore.NewHTTP(blobstore.HTTPConfig{URL: httpBlobSrv.URL, TokenFile: blobTokFile, AllowInsecureHTTPForTest: true})
	if err != nil {
		t.Fatal(err)
	}
	const sampleID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if err := httpBlobs.Put(ctx, "u_alice", sampleID, bytes.NewReader([]byte("alice-secret")), 12); err != nil {
		t.Fatal(err)
	}
	if _, err := httpBlobs.Get(ctx, "u_bob", sampleID); !errors.Is(err, blobstore.ErrNotFound) {
		t.Fatalf("HTTP BlobStore cross-owner Get leaked: want ErrNotFound, got %v", err)
	}
	if resBob, _, err := httpBlobs.List(ctx, "u_bob", "", ""); err != nil || len(resBob) != 0 {
		t.Fatalf("HTTP BlobStore cross-owner List leaked: %+v err=%v", resBob, err)
	}

	runner, _ := jobs.NewRunner(jobs.RunnerOptions{Store: st, Bus: bus, Workers: 2})
	_ = runner.Start(ctx)
	defer runner.Close()

	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	nowMu := &sync.Mutex{}
	nowFn := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	ownerLocks := gc.NewOwnerLocks()
	ckptSvc, _ := checkpoint.NewService(checkpoint.Options{
		DB: st, BlobStore: blobs, Keys: lp, Sandboxes: sbxMgr, Images: reg,
		OwnerLocker: ownerLocks, Bus: bus, Runner: runner, Cipher: crypto.CipherXChaCha20Poly1305, Logger: logger,
	})
	defer func() { _ = ckptSvc.Close() }()
	cloneSvc, _ := clone.NewService(clone.Options{
		DB: st, Config: cfg, BlobStore: blobs, Keys: lp, Sandboxes: sbxMgr,
		OwnerLocker: ownerLocks, Bus: bus, Runner: runner, Cipher: crypto.CipherXChaCha20Poly1305, Logger: logger,
	})
	gcSvc, _ := gc.NewService(gc.Options{
		DB: st, BlobStore: blobs, OwnerLocks: ownerLocks, Bus: bus, Grace: time.Hour, Now: nowFn, Logger: logger,
	})
	usageSvc, err := usage.NewService(usage.Options{DB: st, BlobStore: blobs, Sandboxes: sbxMgr, Bus: bus})
	if err != nil {
		t.Fatal(err)
	}
	diffSvc, _ := diff.NewService(diff.Options{DB: st, BlobStore: blobs, Keys: lp, Sandboxes: sbxMgr, Images: reg, OwnerLocker: ownerLocks, Logger: logger})

	// Create owner A (with hooks) and owner B sandboxes.
	sbA, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID: "u_alice", Name: "alice-box", Username: "alice", Image: "ubuntu-24.04@1.0.0",
		Hooks: &sandbox.Hooks{PreStart: hookSrv.URL + "/pre", SecretRef: "alice.secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	sbB, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID: "u_bob", Name: "bob-box", Username: "bob", Image: "ubuntu-24.04@1.0.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, sb := range []*sandbox.Sandbox{sbA, sbB} {
		if os.Geteuid() != 0 && os.Getuid() > 0 {
			_, _ = st.DB().ExecContext(ctx, `UPDATE sandboxes SET userns_uid_base = ? WHERE id = ?`, os.Getuid(), sb.ID)
		}
		d, _ := sbxMgr.SandboxDir(sb.ID)
		for _, sub := range []string{"upper/etc", "work", "home", "rootfs", "etc", "logs"} {
			_ = os.MkdirAll(filepath.Join(d, sub), 0o755)
		}
		_ = os.WriteFile(filepath.Join(d, "home", sb.OwnerID+".txt"), []byte("data-for-"+sb.OwnerID), 0o644)
	}

	cpA, err := ckptSvc.CreateSync(ctx, sbA.ID, checkpoint.CreateRequest{Scope: "home", Kind: checkpoint.KindManual})
	if err != nil {
		t.Fatal(err)
	}
	cpB, err := ckptSvc.CreateSync(ctx, sbB.ID, checkpoint.CreateRequest{Scope: "home", Kind: checkpoint.KindManual})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Key isolation: owner A key != owner B key; LocalFS & HTTPBlobStore isolation.
	kA, _ := lp.GetOwnerKey(ctx, "u_alice", keys.PurposeEnc, 1)
	kB, _ := lp.GetOwnerKey(ctx, "u_bob", keys.PurposeEnc, 1)
	defer kA.Zeroize()
	defer kB.Zeroize()
	if kA.Key.Equal(kB.Key) {
		t.Fatalf("cross-owner enc keys matched!")
	}
	if _, err := blobs.Get(ctx, "u_bob", cpA.Checkpoints[0].ManifestBlobID); !errors.Is(err, blobstore.ErrNotFound) {
		t.Fatalf("LocalFS cross-owner Get leaked: %v", err)
	}

	// 2. GC of u_alice never touches u_bob's blobs even after advancing clock & Force: true!
	nowMu.Lock()
	now = now.Add(4 * time.Hour)
	nowMu.Unlock()
	gcRep, err := gcSvc.Run(ctx, gc.RunRequest{OwnerID: "u_alice", Force: true, Actor: "s065"})
	if err != nil {
		t.Fatalf("gc(u_alice): %v", err)
	}
	if len(gcRep.Owners) != 1 || gcRep.Owners[0].OwnerID != "u_alice" {
		t.Fatalf("filtered GC touched unexpected owners: %+v", gcRep.Owners)
	}
	if missing, mErr := blobs.Check(ctx, "u_bob", []string{cpB.Checkpoints[0].ManifestBlobID}); mErr != nil || len(missing) != 0 {
		t.Fatalf("GC of u_alice affected u_bob blobs: missing=%v err=%v", missing, mErr)
	}

	// 3. Cross-owner clone refused.
	if _, err := cloneSvc.CloneSync(ctx, sbA.ID, clone.Request{OwnerID: "u_bob", Name: "stolen"}); !errors.Is(err, clone.ErrCrossOwnerClone) {
		t.Fatalf("cross-owner clone: want ErrCrossOwnerClone, got %v", err)
	}

	// 4. Cross-owner usage & diff isolation.
	uA, err := usageSvc.Owner(ctx, "u_alice")
	if err != nil {
		t.Fatal(err)
	}
	uB, err := usageSvc.Owner(ctx, "u_bob")
	if err != nil {
		t.Fatal(err)
	}
	if uA.SandboxCount != 1 || uB.SandboxCount != 1 || uA.CheckpointsUniqueBytes == 0 || uB.CheckpointsUniqueBytes == 0 {
		t.Fatalf("unexpected usage isolation: uA=%+v uB=%+v", uA, uB)
	}
	if _, err := diffSvc.Diff(ctx, sbA.ID, diff.Request{Kind: "home", Against: "checkpoint:" + cpB.Checkpoints[0].ID, To: "now"}); !errors.Is(err, diff.ErrNotFound) {
		t.Fatalf("cross-owner checkpoint diff: want ErrNotFound, got %v", err)
	}

	// 5. Failing hook never leaks hookSecretSentinel or master/derived keys anywhere in logs/errors/JSON/audit!
	hookErr := hooksSvc.RunPreStart(ctx, sbA)
	if hookErr == nil {
		t.Fatalf("expected hook failure")
	}

	sbJSON, _ := json.Marshal(sbA)
	var auditDump, eventDump string
	_ = st.DB().QueryRowContext(ctx, `SELECT GROUP_CONCAT(details_json, '|') FROM audit`).Scan(&auditDump)
	_ = st.DB().QueryRowContext(ctx, `SELECT GROUP_CONCAT(payload_json, '|') FROM events`).Scan(&eventDump)

	kARaw := kA.Key.CopyBytes()
	kBRaw := kB.Key.CopyBytes()
	secrets := [][]byte{masterRaw, kARaw[:], kBRaw[:], []byte(hookSecretSentinel)}
	logMu.Lock()
	logStr := logBuf.String()
	logMu.Unlock()

	allOut := strings.Join([]string{logStr, hookErr.Error(), string(sbJSON), auditDump, eventDump}, "\n")
	for _, s := range secrets {
		for _, needle := range []string{
			string(s),
			hex.EncodeToString(s),
			base64.StdEncoding.EncodeToString(s),
			base64.RawStdEncoding.EncodeToString(s),
		} {
			if needle != "" && strings.Contains(allOut, needle) {
				t.Fatalf("SECRET MATERIAL LEAK DETECTED across logs/errors/JSON/audit/events")
			}
		}
	}
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}
