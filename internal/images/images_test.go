package images_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/store"
)

func setupTestRegistry(t *testing.T) (*images.Registry, *layers.Store, *store.Store, string) {
	t.Helper()
	root := t.TempDir()
	db, err := store.Open(context.Background(), filepath.Join(root, "strata.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	reqRoot := false
	ls, err := layers.NewStore(layers.Options{
		LayersDir:        filepath.Join(root, "layers"),
		TmpDir:           filepath.Join(root, "tmp"),
		DB:               db,
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatalf("layers.NewStore: %v", err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})

	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(root, "images"),
		LayerStore: ls,
		DB:         db,
	})
	if err != nil {
		t.Fatalf("images.NewRegistry: %v", err)
	}
	return reg, ls, db, root
}

func sealDummyLayer(t *testing.T, ls *layers.Store, name, version string, kind layers.Kind, fileBody string) layers.Meta {
	t.Helper()
	st, err := ls.NewStage(name)
	if err != nil {
		t.Fatalf("NewStage: %v", err)
	}
	if err := os.WriteFile(filepath.Join(st.DiffDir, name+".txt"), []byte(fileBody), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	m, err := ls.Seal(context.Background(), st, layers.SealInput{
		Name:    name,
		Version: version,
		Kind:    kind,
		SBOM: layers.SBOM{
			Format:   "dpkg-query",
			Packages: []layers.Package{{Name: name + "-pkg", Version: version, Arch: "amd64"}},
		},
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return m
}

func TestParseRefAndSemver(t *testing.T) {
	if _, err := images.ParseRef("../evil"); !errors.Is(err, images.ErrInvalidRef) {
		t.Fatalf("expected ErrInvalidRef for traversal, got %v", err)
	}
	if _, err := images.ParseRef("ubuntu@not-semver"); !errors.Is(err, images.ErrInvalidRef) {
		t.Fatalf("expected ErrInvalidRef for bad semver, got %v", err)
	}
	if _, err := images.ParseRef("ubuntu@1.0.0@extra"); !errors.Is(err, images.ErrInvalidRef) {
		t.Fatalf("expected ErrInvalidRef for multiple @, got %v", err)
	}
	ref, err := images.ParseRef("ubuntu-24.04@1.2.3")
	if err != nil || ref.Name != "ubuntu-24.04" || ref.Version != "1.2.3" || !ref.HasVersion {
		t.Fatalf("unexpected ParseRef result: %+v err=%v", ref, err)
	}
	if images.CompareSemver("1.10.0", "1.2.0") <= 0 {
		t.Fatal("expected 1.10.0 > 1.2.0")
	}
	if images.CompareSemver("1.0.0", "1.0.0-rc.1") <= 0 {
		t.Fatal("expected stable release 1.0.0 > pre-release 1.0.0-rc.1")
	}
}

func TestRegistryLifecycleInspectVerifyDeleteAndGC(t *testing.T) {
	ctx := context.Background()
	reg, ls, db, root := setupTestRegistry(t)

	base1 := sealDummyLayer(t, ls, "ubuntu-base", "1.0.0", layers.KindBase, "base-v1")
	base2 := sealDummyLayer(t, ls, "ubuntu-base", "1.1.0", layers.KindBase, "base-v2")
	tcGo := sealDummyLayer(t, ls, "go", "1.27.4", layers.KindToolchain, "go-toolchain")
	tcOrphan := sealDummyLayer(t, ls, "rust", "1.83.0", layers.KindToolchain, "rust-orphan")

	m1, err := reg.Register(ctx, images.RegisterInput{
		Name:         "ubuntu-24.04",
		Version:      "1.0.0",
		LayerDigests: []string{base1.Digest, tcGo.Digest},
		Labels:       map[string]string{"track": "lts"},
	})
	if err != nil {
		t.Fatalf("Register 1.0.0: %v", err)
	}
	if m1.BaseDigest != base1.Digest {
		t.Fatalf("unexpected BaseDigest: %s", m1.BaseDigest)
	}

	if _, err := os.Stat(filepath.Join(root, "images", "ubuntu-24.04", "1.0.0.json")); err != nil {
		t.Fatalf("expected manifest JSON on disk: %v", err)
	}

	// Register higher version using base2 only.
	if _, err := reg.Register(ctx, images.RegisterInput{
		Name:         "ubuntu-24.04",
		Version:      "1.1.0",
		LayerDigests: []string{base2.Digest},
	}); err != nil {
		t.Fatalf("Register 1.1.0: %v", err)
	}

	// Unversioned resolve must select highest semver (1.1.0).
	latest, err := reg.Resolve(ctx, "ubuntu-24.04")
	if err != nil {
		t.Fatalf("Resolve latest: %v", err)
	}
	if latest.Version != "1.1.0" {
		t.Fatalf("expected latest 1.1.0, got %s", latest.Version)
	}

	// Inspect combines layer SBOMs and toolchains.
	det, err := reg.Inspect(ctx, "ubuntu-24.04@1.0.0")
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if len(det.Toolchains) != 1 || det.Toolchains[0] != "go" || len(det.Packages) != 2 {
		t.Fatalf("unexpected Inspect details: %+v", det)
	}

	// Full Verify passes when untouched.
	if ver, err := reg.Verify(ctx, "ubuntu-24.04@1.0.0"); err != nil || !ver.Verified {
		t.Fatalf("expected Verify pass, got ver=%+v err=%v", ver, err)
	}

	// Negative tests.
	t.Run("reject > 10 layers", func(t *testing.T) {
		var tooMany []string
		tooMany = append(tooMany, base1.Digest)
		for i := range 10 {
			tc := sealDummyLayer(t, ls, fmt.Sprintf("tc-%d", i), "1.0.0", layers.KindToolchain, fmt.Sprintf("tc-%d", i))
			tooMany = append(tooMany, tc.Digest)
		}
		if _, err := reg.Register(ctx, images.RegisterInput{
			Name:         "too-deep",
			Version:      "1.0.0",
			LayerDigests: tooMany,
		}); !errors.Is(err, images.ErrTooManyLayers) {
			t.Fatalf("expected ErrTooManyLayers, got %v", err)
		}
	})

	t.Run("reject toolchain as base layer and duplicate layer", func(t *testing.T) {
		if _, err := reg.Register(ctx, images.RegisterInput{
			Name:         "bad-order",
			Version:      "1.0.0",
			LayerDigests: []string{tcGo.Digest},
		}); !errors.Is(err, images.ErrInvalidLayers) {
			t.Fatalf("expected ErrInvalidLayers when toolchain is layer[0], got %v", err)
		}
		if _, err := reg.Register(ctx, images.RegisterInput{
			Name:         "dup-layer",
			Version:      "1.0.0",
			LayerDigests: []string{base1.Digest, base1.Digest},
		}); !errors.Is(err, images.ErrInvalidLayers) {
			t.Fatalf("expected ErrInvalidLayers for duplicate digest, got %v", err)
		}
	})

	t.Run("delete blocked by active sandbox and allowed after soft delete", func(t *testing.T) {
		now := time.Now().UnixNano()
		if _, err := db.DB().ExecContext(ctx, `
			INSERT INTO sandboxes(id, owner_id, name, username, uid, image, limits_json, idle_policy_json, state, created_at, updated_at)
			VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			"sbx-1", "owner-1", "dev", "alice", 10000, "ubuntu-24.04@1.0.0", `{}`, `{}`, "stopped", now, now,
		); err != nil {
			t.Fatalf("insert sandbox: %v", err)
		}
		if _, err := reg.Delete(ctx, "ubuntu-24.04@1.0.0"); !errors.Is(err, images.ErrInUse) {
			t.Fatalf("expected ErrInUse while active sandbox exists, got %v", err)
		}
		if _, err := db.DB().ExecContext(ctx, `UPDATE sandboxes SET deleted_at = ? WHERE id = ?`, now, "sbx-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := reg.Delete(ctx, "ubuntu-24.04@1.0.0"); err != nil {
			t.Fatalf("Delete after sandbox soft-delete: %v", err)
		}
	})

	// Explicit GC removes unreferenced base1, tcGo, tcOrphan, and tc-0..9 while preserving base2!
	gcRes, err := reg.GC(ctx)
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if len(gcRes.DeletedLayers) < 3 {
		t.Fatalf("expected orphaned layers (including %s) deleted, got %v", tcOrphan.Digest, gcRes.DeletedLayers)
	}
	if _, err := ls.VerifyFast(ctx, base2.Digest); err != nil {
		t.Fatalf("expected base2 preserved after GC: %v", err)
	}
	if _, err := ls.VerifyFast(ctx, tcOrphan.Digest); !errors.Is(err, layers.ErrNotFound) {
		t.Fatalf("expected tcOrphan purged by GC, got %v", err)
	}
}
