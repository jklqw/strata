package checkpoint_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/checkpoint"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

type testImageRegistry struct {
	reg *images.Registry
}

func (t testImageRegistry) Resolve(ctx context.Context, rawRef string) (images.Manifest, error) {
	return t.reg.Resolve(ctx, rawRef)
}

func (t testImageRegistry) Inspect(ctx context.Context, rawRef string) (images.Details, error) {
	return t.reg.Inspect(ctx, rawRef)
}

func (t testImageRegistry) PrepareMount(ctx context.Context, ref string, tcs ...string) ([]layers.VerifiedMountLayer, error) {
	return t.reg.PrepareMount(ctx, ref, tcs...)
}

type fakeSandboxStoreMap struct {
	dir string
	sb  *sandbox.Sandbox
}

func (f *fakeSandboxStoreMap) Get(_ context.Context, id string) (*sandbox.Sandbox, error) {
	if f.sb != nil && f.sb.ID == id {
		cp := *f.sb
		return &cp, nil
	}
	return nil, sandbox.ErrNotFound
}
func (f *fakeSandboxStoreMap) SandboxDir(id string) (string, error) {
	return filepath.Join(f.dir, id), nil
}

func TestSystemCheckpointCapturesAndExposesPackageManifestSafely(t *testing.T) {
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

	st, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	reqRoot := false
	ls, err := layers.NewStore(layers.Options{
		LayersDir:        filepath.Join(tmp, "layers"),
		TmpDir:           filepath.Join(tmp, "tmp"),
		DB:               st,
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	stage, err := ls.NewStage("base")
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"var/lib/dpkg", "var/lib/apt", "etc/apt/sources.list.d", "usr/share/keyrings"} {
		if err := os.MkdirAll(filepath.Join(stage.DiffDir, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	baseStatus := "Package: base-files\nStatus: install ok installed\nArchitecture: amd64\nVersion: 13ubuntu10\n\nPackage: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.2.21\n"
	if err := os.WriteFile(filepath.Join(stage.DiffDir, "var/lib/dpkg/status"), []byte(baseStatus), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stage.DiffDir, "etc/apt/sources.list"), []byte("deb http://archive.ubuntu.com/ubuntu noble main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	baseMeta, err := ls.Seal(ctx, stage, layers.SealInput{
		Name:    "ubuntu-24.04",
		Version: "1.0.1",
		Kind:    layers.KindBase,
		SBOM: layers.SBOM{
			Format: "dpkg-query",
			Packages: []layers.Package{
				{Name: "base-files", Version: "13ubuntu10", Arch: "amd64"},
				{Name: "bash", Version: "5.2.21", Arch: "amd64"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(tmp, "images"),
		LayerStore: ls,
		DB:         st,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name:         "ubuntu-24.04",
		Version:      "1.0.1",
		LayerDigests: []string{baseMeta.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	blobs, err := blobstore.NewLocalFS(filepath.Join(tmp, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	mkPath := filepath.Join(tmp, "master.key")
	if err := os.WriteFile(mkPath, bytes.Repeat([]byte{0x51}, keys.KeySize), 0o600); err != nil {
		t.Fatal(err)
	}
	kp, err := keys.NewLocalProvider(mkPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = kp.Close() }()

	sbID := "sbx_pmtest1"
	sbDir := filepath.Join(tmp, "sandboxes", sbID)
	for _, rel := range []string{"upper/var/lib/dpkg", "upper/var/lib/apt", "upper/etc/apt/sources.list.d", "home"} {
		if err := os.MkdirAll(filepath.Join(sbDir, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// Upper status adds tree (manual) and libdep1 (auto) + hostile invalid stanza ignored safely.
	upperStatus := baseStatus + "\nPackage: libdep1\nStatus: install ok installed\nVersion: 1.0\n\nPackage: tree\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.1.1\n\nPackage: BAD NAME!\nStatus: install ok installed\nVersion: 1.0\n"
	if err := os.WriteFile(filepath.Join(sbDir, "upper/var/lib/dpkg/status"), []byte(upperStatus), 0o644); err != nil {
		t.Fatal(err)
	}
	extStates := "Package: base-files\nAuto-Installed: 1\n\nPackage: bash\nAuto-Installed: 1\n\nPackage: libdep1\nAuto-Installed: 1\n\nPackage: tree\nAuto-Installed: 0\n"
	if err := os.WriteFile(filepath.Join(sbDir, "upper/var/lib/apt/extended_states"), []byte(extStates), 0o644); err != nil {
		t.Fatal(err)
	}
	secretApt := "machine repo.example.com login alice password SUPER_SECRET_APT_PASS\n"
	if err := os.WriteFile(filepath.Join(sbDir, "upper/etc/apt/sources.list.d/custom.list"), []byte(secretApt), 0o600); err != nil {
		t.Fatal(err)
	}
	// Symlink escape attempt in keyrings must be rejected/ignored safely by openat2.
	outside := filepath.Join(tmp, "host_secret.gpg")
	if err := os.WriteFile(outside, []byte("HOSTKEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(sbDir, "upper/etc/apt/keyrings"), 0o755)
	_ = os.Symlink(outside, filepath.Join(sbDir, "upper/etc/apt/keyrings/evil.gpg"))

	sb := &sandbox.Sandbox{
		ID:       sbID,
		OwnerID:  "u_pm1",
		Name:     "pmbox",
		Username: "alice",
		Image:    "ubuntu-24.04@1.0.1",
		State:    sandbox.StateStopped,
	}
	if _, err := st.DB().ExecContext(ctx, `
		INSERT INTO sandboxes (id, owner_id, name, username, uid, image, toolchains_json, state, limits_json, idle_policy_json, env_json, created_at, updated_at)
		VALUES (?, ?, ?, ?, 10000, ?, '[]', 'stopped', '{}', '{}', '{}', 1, 1)
	`, sb.ID, sb.OwnerID, sb.Name, sb.Username, sb.Image); err != nil {
		t.Fatal(err)
	}

	svc, err := checkpoint.NewService(checkpoint.Options{
		DB:          st,
		BlobStore:   blobs,
		Keys:        kp,
		Sandboxes:   &fakeSandboxStoreMap{dir: filepath.Join(tmp, "sandboxes"), sb: sb},
		Images:      testImageRegistry{reg: reg},
		ChunkConfig: chunker.Config{MinSize: 64 * 1024, AvgSize: 128 * 1024, MaxSize: 256 * 1024},
		Cipher:      crypto.CipherXChaCha20Poly1305,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Close() }()

	res, err := svc.CreateSync(ctx, sb.ID, checkpoint.CreateRequest{Scope: "system", Mode: "consistent", Kind: "manual"})
	if err != nil {
		t.Fatalf("CreateSync: %v", err)
	}
	cpID := res.Checkpoints[0].ID

	// Verify GET exposes decrypted PackageManifest with exact manual list & hashed apt sources, never apt secrets!
	got, err := svc.Get(ctx, sb.ID, cpID)
	if err != nil {
		t.Fatalf("Get checkpoint: %v", err)
	}
	if got.PackageManifest == nil {
		t.Fatal("expected PackageManifest populated on system checkpoint inspect")
	}
	if !slices.Equal(got.PackageManifest.ManualPackages, []string{"tree"}) {
		t.Fatalf("ManualPackages=%v, want [tree]", got.PackageManifest.ManualPackages)
	}
	if len(got.PackageManifest.Packages) != 4 {
		t.Fatalf("len(Packages)=%d, want 4 (%+v)", len(got.PackageManifest.Packages), got.PackageManifest.Packages)
	}
	wantSum := sha256.Sum256([]byte(secretApt))
	wantHex := hex.EncodeToString(wantSum[:])
	var sawCustom bool
	for _, a := range got.PackageManifest.AptSources {
		if a.Name == "etc/apt/sources.list.d/custom.list" && a.SHA256 == wantHex {
			sawCustom = true
		}
	}
	if !sawCustom {
		t.Fatalf("expected hashed custom.list in AptSources, got %+v", got.PackageManifest.AptSources)
	}
	for _, kr := range got.PackageManifest.AptKeyrings {
		if strings.Contains(kr.Name, "evil") {
			t.Fatalf("symlinked keyring leaked into AptKeyrings: %+v", got.PackageManifest.AptKeyrings)
		}
	}

	// Ensure no plaintext secret leaked into SQLite checkpoints table.
	var metaJSON, label string
	_ = st.DB().QueryRowContext(ctx, `SELECT meta_json, label FROM checkpoints WHERE id = ?`, cpID).Scan(&metaJSON, &label)
	if strings.Contains(metaJSON, "tree") || strings.Contains(metaJSON, "SUPER_SECRET") {
		t.Fatalf("plaintext package manifest leaked into SQLite checkpoints row: %s", metaJSON)
	}
}
