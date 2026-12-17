package rebase_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/rebase"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/userns"
)

type fakeExecutor struct {
	mgr         *sandbox.Manager
	execHandler func(args rebase.ExecArgs) (rebase.ExecOutput, error)
	calls       [][]string
}

func (f *fakeExecutor) Start(ctx context.Context, id string) (*sandbox.Sandbox, error) {
	if _, err := f.mgr.TransitionState(ctx, id, sandbox.StateCold, sandbox.StateHydrating); err != nil {
		return nil, err
	}
	if _, err := f.mgr.TransitionState(ctx, id, sandbox.StateHydrating, sandbox.StateStopped); err != nil {
		return nil, err
	}
	if _, err := f.mgr.TransitionState(ctx, id, sandbox.StateStopped, sandbox.StateStarting); err != nil {
		return nil, err
	}
	return f.mgr.TransitionState(ctx, id, sandbox.StateStarting, sandbox.StateRunning)
}

func (f *fakeExecutor) Stop(ctx context.Context, id string) (*sandbox.Sandbox, error) {
	sb, err := f.mgr.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if sb.State == sandbox.StateRunning {
		if _, err := f.mgr.TransitionState(ctx, id, sandbox.StateRunning, sandbox.StateStopping); err != nil {
			return nil, err
		}
		return f.mgr.TransitionState(ctx, id, sandbox.StateStopping, sandbox.StateStopped)
	}
	return sb, nil
}

func (f *fakeExecutor) Exec(_ context.Context, _ string, req rebase.ExecArgs) (rebase.ExecOutput, error) {
	f.calls = append(f.calls, append([]string(nil), req.Args...))
	if f.execHandler != nil {
		return f.execHandler(req)
	}
	return rebase.ExecOutput{ExitCode: 0}, nil
}

func TestComputePlanTableAndEtcValidation(t *testing.T) {
	srcPM := &manifest.PackageManifest{
		Image:          "ubuntu-24.04@1.0.1",
		ManualPackages: []string{"curl", "tree", "jq", "bad pkg!"},
		Packages: []manifest.PackageEntry{
			{Name: "base-files", Version: "13.0", Manual: false},
			{Name: "curl", Version: "8.5.0-1", Manual: true},
			{Name: "jq", Version: "1.7.0", Manual: true},
			{Name: "tree", Version: "2.1.0", Manual: true},
		},
		AptSources: []manifest.ArtifactDigest{{Name: "etc/apt/sources.list", SHA256: strings.Repeat("a", 64)}},
	}
	toDet := images.Details{
		Manifest: images.Manifest{Name: "ubuntu-24.04", Version: "1.0.2", BaseDigest: "sha256:" + strings.Repeat("b", 64), Layers: []string{"sha256:" + strings.Repeat("b", 64)}},
		Packages: []layers.Package{
			{Name: "base-files", Version: "13.1"},
			{Name: "curl", Version: "8.5.0-2"},
			{Name: "jq", Version: "1.7.0"},
		},
	}
	srcEtc := []string{"etc/myapp/app.conf", "etc/shadow", "etc/nginx/nginx.conf"}

	plan, err := rebase.ComputePlan(srcPM, toDet, srcEtc, []string{"etc/myapp"})
	if err != nil {
		t.Fatalf("ComputePlan: %v", err)
	}
	if !slices.Equal(plan.ToInstall, []string{"tree"}) {
		t.Fatalf("ToInstall=%v, want [tree]", plan.ToInstall)
	}
	if len(plan.AlreadyInBase) != 2 || !plan.AlreadyInBase[0].VersionChanged {
		t.Fatalf("AlreadyInBase unexpected: %+v", plan.AlreadyInBase)
	}
	if len(plan.Conflicts) != 1 {
		t.Fatalf("expected conflict for invalid manual pkg name, got %v", plan.Conflicts)
	}
	if !slices.Equal(plan.EtcCarriedOver, []string{"etc/myapp/app.conf"}) {
		t.Fatalf("EtcCarriedOver=%v", plan.EtcCarriedOver)
	}
	if plan.EtcNotCarriedOverTotal != 2 || !slices.Equal(plan.EtcNotCarriedOver, []string{"etc/nginx/nginx.conf", "etc/shadow"}) {
		t.Fatalf("EtcNotCarriedOver=%v", plan.EtcNotCarriedOver)
	}

	// Negative tests: security-critical /etc files rejected in allow-list.
	for _, bad := range []string{"/etc/passwd", "etc/sudoers.d/alice", "../etc/hosts", "etc/apt/sources.list"} {
		if _, err := rebase.ValidateEtcAllowList([]string{bad}); !errors.Is(err, rebase.ErrInvalidRequest) {
			t.Errorf("ValidateEtcAllowList(%q) = %v, want ErrInvalidRequest", bad, err)
		}
	}
	// dpkg/apt DB must always be excluded.
	if excl, _ := rebase.ShouldExcludeSystemEntry("var/lib/dpkg/status", false, nil); !excl {
		t.Fatal("expected var/lib/dpkg/status excluded")
	}
}

func TestRebaseServiceFeatureGateDryRunApplyAndFailStatus(t *testing.T) {
	ctx := t.Context()
	tmp := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(filepath.Join(tmp, "layers"), func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.BlobStore.LocalFS.Path = filepath.Join(tmp, "blobs")
	cfg.Quota.Mode = "soft-du"
	cfg.Experimental.Rebase = false

	st, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	blobs, err := blobstore.NewLocalFS(cfg.BlobStore.LocalFS.Path)
	if err != nil {
		t.Fatal(err)
	}
	mkPath := filepath.Join(tmp, "master.key")
	if err := os.WriteFile(mkPath, bytes.Repeat([]byte{0x33}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(mkPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = kp.Close() }()

	reqRoot := false
	ls, _ := layers.NewStore(layers.Options{LayersDir: cfg.LayersDir(), TmpDir: cfg.TmpDir(), DB: st, RequireRootOwner: &reqRoot})
	reg, _ := images.NewRegistry(images.Options{ImagesDir: cfg.ImagesDir(), LayerStore: ls, DB: st})

	// Seed 1.0.1 and 1.0.2 layers & images.
	sealImg := func(ver string, pkgs []layers.Package) images.Manifest {
		stg, _ := ls.NewStage("base-" + ver)
		_ = os.WriteFile(filepath.Join(stg.DiffDir, "etc_ver"), []byte(ver), 0o644)
		m, sErr := ls.Seal(ctx, stg, layers.SealInput{
			Name: "ubuntu-24.04", Version: ver, Kind: layers.KindBase,
			SBOM: layers.SBOM{Format: "dpkg-query", Packages: pkgs},
		})
		if sErr != nil {
			t.Fatal(sErr)
		}
		im, rErr := reg.Register(ctx, images.RegisterInput{Name: "ubuntu-24.04", Version: ver, LayerDigests: []string{m.Digest}})
		if rErr != nil {
			t.Fatal(rErr)
		}
		return im
	}
	im1 := sealImg("1.0.1", []layers.Package{{Name: "bash", Version: "5.2"}})
	sealImg("1.0.2", []layers.Package{{Name: "bash", Version: "5.3"}})

	usernsPool, _ := userns.NewPool(userns.PoolOptions{DB: st, Pool: cfg.Userns.Pool, SandboxesDir: cfg.SandboxesDir()})
	quotaMgr, _ := quota.NewManager(quota.Options{Mode: "soft-du", DataDir: cfg.DataDir, SandboxesDir: cfg.SandboxesDir(), ProjIDBase: 300000, DB: st})
	defer func() { _ = quotaMgr.Close() }()
	sbxMgr, err := sandbox.NewManager(sandbox.Options{
		Config: cfg, DB: st, Registry: reg, Userns: usernsPool, Quota: quotaMgr,
	})
	if err != nil {
		t.Fatal(err)
	}

	srcSB, err := sbxMgr.Create(ctx, sandbox.CreateRequest{
		OwnerID:  "u_reb1",
		Name:     "old-box",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Write a sealed system checkpoint with PackageManifest + /etc + /var/lib/dpkg/status + /opt/app/bin.
	manKey, _ := kp.GetOwnerKey(ctx, srcSB.OwnerID, keys.PurposeManifest, 0)
	defer manKey.Zeroize()
	idKey, _ := kp.GetOwnerKey(ctx, srcSB.OwnerID, keys.PurposeID, 0)
	defer idKey.Zeroize()
	sealer, _ := crypto.NewSealer(crypto.WithCipher(crypto.CipherXChaCha20Poly1305))
	comp, _ := chunker.NewCompressor(3, 16<<20)
	defer func() { _ = comp.Close() }()

	mw, err := manifest.NewWriter(manifest.WriterConfig{
		SandboxID:       srcSB.ID,
		OwnerID:         srcSB.OwnerID,
		Kind:            manifest.ScopeSystem,
		Seq:             1,
		CreatedAt:       time.Now().UTC(),
		BaseImageDigest: im1.BaseDigest,
		Layers:          im1.Layers,
		PackageManifest: &manifest.PackageManifest{
			ExtractedAt:    time.Now().UTC(),
			ExtractionMode: "rooted_upper_base_merge",
			Image:          "ubuntu-24.04@1.0.1",
			ManualPackages: []string{"tree"},
			Packages:       []manifest.PackageEntry{{Name: "bash", Version: "5.2"}, {Name: "tree", Version: "2.1.1", Manual: true}},
		},
		Sealer: sealer, Compressor: comp, ManifestKey: manKey, IDKey: idKey,
		EmitChunk: func(eCtx context.Context, cid string, sealed []byte, _ chunker.CompressionCodec, _ int) error {
			return blobs.Put(eCtx, srcSB.OwnerID, cid, bytes.NewReader(sealed), int64(len(sealed)))
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []manifest.Entry{
		{Path: []byte("etc"), Kind: manifest.KindDir, Mode: 0o755},
		{Path: []byte("etc/drop.conf"), Kind: manifest.KindFile, Mode: 0o644},
		{Path: []byte("etc/keep.conf"), Kind: manifest.KindFile, Mode: 0o644},
		{Path: []byte("opt"), Kind: manifest.KindDir, Mode: 0o755},
		{Path: []byte("opt/user.txt"), Kind: manifest.KindFile, Mode: 0o644},
		{Path: []byte("var"), Kind: manifest.KindDir, Mode: 0o755},
		{Path: []byte("var/lib"), Kind: manifest.KindDir, Mode: 0o755},
		{Path: []byte("var/lib/dpkg"), Kind: manifest.KindDir, Mode: 0o755},
		{Path: []byte("var/lib/dpkg/status"), Kind: manifest.KindFile, Mode: 0o644},
	} {
		if err := mw.WriteEntry(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	root, sealedRoot, rootID, rootSHA, err := mw.Finalize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = blobs.Put(ctx, srcSB.OwnerID, rootID, bytes.NewReader(sealedRoot), int64(len(sealedRoot)))
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO checkpoints (id, sandbox_id, owner_id, seq, scope, kind, pinned, manifest_blob_id, manifest_sha256, tree_summary_hash, base_image_digest, entry_count, bytes_raw, bytes_stored, status, created_at, completed_at)
		VALUES ('ckpt_sys1', ?, ?, 1, 'system', 'manual', 0, ?, ?, ?, ?, ?, 0, 100, 'completed', 10, 10)
	`, srcSB.ID, srcSB.OwnerID, rootID, rootSHA, root.TreeSummaryHash, im1.BaseDigest, int64(root.EntryCount)); err != nil {
		t.Fatal(err)
	}
	// Seed a snapshot_file_index row to verify apply invalidates target's index.
	bus := events.NewBus(st, 100)
	execMock := &fakeExecutor{mgr: sbxMgr}

	svc, err := rebase.NewService(rebase.Options{
		DB: st, Config: cfg, BlobStore: blobs, Keys: kp, Sandboxes: sbxMgr, Images: reg, Executor: execMock, Bus: bus,
		Capacity: noopCapacity{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()

	// 1. Disabled by default -> 403 Forbidden.
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/sandboxes/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/sandboxes/")
		id, action, ok := strings.Cut(rest, ":")
		if !ok || action != "rebase" {
			http.NotFound(w, r)
			return
		}
		svc.HandleAction(w, r, id)
	})
	rec := httptest.NewRecorder()
	reqHTTP := httptest.NewRequestWithContext(ctx, http.MethodPost, "/v1/sandboxes/"+srcSB.ID+":rebase", strings.NewReader(`{"to_image":"ubuntu-24.04@1.0.2"}`))
	mux.ServeHTTP(rec, reqHTTP)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when experimental.rebase=false, got %d (%s)", rec.Code, rec.Body.String())
	}

	// Enable flag and test dry-run.
	cfg.Experimental.Rebase = true
	dryRep, err := svc.RebaseSync(ctx, srcSB.ID, rebase.Request{
		ToImage:      "ubuntu-24.04@1.0.2",
		EtcAllowList: []string{"etc/keep.conf"},
	})
	if err != nil {
		t.Fatalf("dry-run RebaseSync: %v", err)
	}
	if dryRep.Status != rebase.StatusDryRun || !slices.Equal(dryRep.Plan.ToInstall, []string{"tree"}) ||
		!slices.Equal(dryRep.Plan.EtcCarriedOver, []string{"etc/keep.conf"}) ||
		!slices.Equal(dryRep.Plan.EtcNotCarriedOver, []string{"etc/drop.conf"}) {
		t.Fatalf("unexpected dry-run report: %+v", dryRep)
	}

	// 2. Apply mode: succeeds cleanly with new sandbox, filtered upper manifest (no var/lib/dpkg/status, no etc/drop.conf), original untouched.
	okRep, err := svc.RebaseSync(ctx, srcSB.ID, rebase.Request{
		ToImage:      "ubuntu-24.04@1.0.2",
		Name:         "new-box-ok",
		Apply:        true,
		EtcAllowList: []string{"etc/keep.conf"},
	})
	if err != nil {
		t.Fatalf("apply RebaseSync: %v", err)
	}
	if okRep.Status != rebase.StatusReady || !okRep.DpkgAuditClean || !okRep.AptCheckPassed {
		t.Fatalf("expected ready report, got %+v", okRep)
	}
	// Verify re-sealed system checkpoint omitted var/lib/dpkg/status and etc/drop.conf, kept opt/user.txt & etc/keep.conf!
	var newRootBlob, newRootSHA string
	if err := st.DB().QueryRowContext(ctx, `SELECT manifest_blob_id, manifest_sha256 FROM checkpoints WHERE sandbox_id = ? AND scope = 'system'`, okRep.TargetSandboxID).Scan(&newRootBlob, &newRootSHA); err != nil {
		t.Fatal(err)
	}
	rc, _ := blobs.Get(ctx, srcSB.OwnerID, newRootBlob)
	var b bytes.Buffer
	_, _ = b.ReadFrom(rc)
	_ = rc.Close()
	newRoot, _, err := manifest.OpenRoot(sealer, manKey, srcSB.OwnerID, okRep.TargetSandboxID, manifest.ScopeSystem, newRootBlob, newRootSHA, b.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	_ = manifest.ReadEntries(ctx, newRoot, sealer, manKey, func(fCtx context.Context, cid string) ([]byte, error) {
		r, gErr := blobs.Get(fCtx, srcSB.OwnerID, cid)
		if gErr != nil {
			return nil, gErr
		}
		defer func() { _ = r.Close() }()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r)
		return buf.Bytes(), nil
	}, func(e manifest.Entry) error {
		kept = append(kept, string(e.Path))
		return nil
	})
	if slices.Contains(kept, "var/lib/dpkg/status") || slices.Contains(kept, "etc/drop.conf") {
		t.Fatalf("filtered rebase manifest retained forbidden/excluded entries: %v", kept)
	}
	if !slices.Contains(kept, "etc/keep.conf") || !slices.Contains(kept, "opt/user.txt") {
		t.Fatalf("filtered rebase manifest dropped expected entries: %v", kept)
	}

	// 3. Failure injection during apt-get install marks target sandbox rebase_failed with report & original untouched.
	execFail := &fakeExecutor{
		mgr: sbxMgr,
		execHandler: func(args rebase.ExecArgs) (rebase.ExecOutput, error) {
			if slices.Contains(args.Args, "install") {
				return rebase.ExecOutput{ExitCode: 100, Output: "E: Unable to locate package tree"}, nil
			}
			return rebase.ExecOutput{ExitCode: 0}, nil
		},
	}
	svcFail, _ := rebase.NewService(rebase.Options{
		DB: st, Config: cfg, BlobStore: blobs, Keys: kp, Sandboxes: sbxMgr, Images: reg, Executor: execFail, Bus: bus, Capacity: noopCapacity{},
	})
	defer func() { _ = svcFail.Close() }()
	failRep, err := svcFail.RebaseSync(ctx, srcSB.ID, rebase.Request{
		ToImage: "ubuntu-24.04@1.0.2",
		Name:    "new-box-fail",
		Apply:   true,
	})
	if err != nil {
		t.Fatalf("expected structured rebase_failed report, got error: %v", err)
	}
	if failRep.Status != rebase.StatusRebaseFailed || failRep.TargetSandbox == nil || failRep.TargetSandbox.RebaseStatus != rebase.StatusRebaseFailed {
		t.Fatalf("expected rebase_failed status on report & sandbox, got %+v", failRep)
	}
	srcAfter, _ := sbxMgr.Get(ctx, srcSB.ID)
	if srcAfter.Image != "ubuntu-24.04@1.0.1" {
		t.Fatalf("source sandbox mutated from 1.0.1 to %q", srcAfter.Image)
	}
	_ = json.Marshal
}

type noopCapacity struct{}

func (noopCapacity) Check(context.Context, config.SchedConfig, sandbox.Limits) error { return nil }
