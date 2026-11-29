package layers_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/store"
)

func openTestLayerStore(t *testing.T, withDB bool) (*layers.Store, *store.Store) {
	t.Helper()
	root := t.TempDir()
	var db *store.Store
	if withDB {
		var err error
		db, err = store.Open(context.Background(), filepath.Join(root, "strata.db"))
		if err != nil {
			t.Fatalf("open sqlite store: %v", err)
		}
		t.Cleanup(func() { _ = db.Close() })
	}
	reqRoot := false
	ls, err := layers.NewStore(layers.Options{
		LayersDir:        filepath.Join(root, "layers"),
		TmpDir:           filepath.Join(root, "tmp"),
		DB:               db,
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	return ls, db
}

func populateSampleTree(t *testing.T, diffDir string, reverseOrder bool) {
	t.Helper()
	dirs := []string{
		filepath.Join(diffDir, "etc"),
		filepath.Join(diffDir, "usr", "bin"),
	}
	if reverseOrder {
		dirs = []string{dirs[1], dirs[0]}
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	files := []struct {
		rel  string
		body string
		mode os.FileMode
	}{
		{rel: "etc/os-release", body: "ID=ubuntu\nVERSION_ID=\"24.04\"\n", mode: 0o644},
		{rel: "usr/bin/hello", body: "#!/bin/sh\necho hi\n", mode: 0o755},
	}
	if reverseOrder {
		files[0], files[1] = files[1], files[0]
	}
	for _, f := range files {
		p := filepath.Join(diffDir, f.rel)
		if err := os.WriteFile(p, []byte(f.body), f.mode); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	if err := os.Symlink("../usr/bin/hello", filepath.Join(diffDir, "etc/hello-link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
}

func TestDeterministicTreeDigest(t *testing.T) {
	t1 := t.TempDir()
	t2 := t.TempDir()
	populateSampleTree(t, t1, false)
	populateSampleTree(t, t2, true)

	d1, st1, err := layers.ComputeTreeDigest(t1)
	if err != nil {
		t.Fatalf("ComputeTreeDigest t1: %v", err)
	}
	d2, st2, err := layers.ComputeTreeDigest(t2)
	if err != nil {
		t.Fatalf("ComputeTreeDigest t2: %v", err)
	}
	if d1 != d2 {
		t.Fatalf("expected deterministic identical tree digest, got %s vs %s", d1, d2)
	}
	if st1 != st2 || st1.EntryCount == 0 || st1.SizeBytes == 0 {
		t.Fatalf("unexpected stats mismatch: %+v vs %+v", st1, st2)
	}

	t.Run("content modification changes digest", func(t *testing.T) {
		t3 := t.TempDir()
		populateSampleTree(t, t3, false)
		if err := os.WriteFile(filepath.Join(t3, "etc/os-release"), []byte("ID=ubuntu\nVERSION_ID=\"24.05\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		d3, _, err := layers.ComputeTreeDigest(t3)
		if err != nil {
			t.Fatal(err)
		}
		if d3 == d1 {
			t.Fatal("expected content mutation to change tree digest")
		}
	})

	t.Run("mode modification changes digest", func(t *testing.T) {
		t3 := t.TempDir()
		populateSampleTree(t, t3, false)
		if err := os.Chmod(filepath.Join(t3, "usr/bin/hello"), 0o644); err != nil {
			t.Fatal(err)
		}
		d3, _, err := layers.ComputeTreeDigest(t3)
		if err != nil {
			t.Fatal(err)
		}
		if d3 == d1 {
			t.Fatal("expected mode mutation to change tree digest")
		}
	})

	t.Run("symlink target modification changes digest", func(t *testing.T) {
		t3 := t.TempDir()
		populateSampleTree(t, t3, false)
		link := filepath.Join(t3, "etc/hello-link")
		_ = os.Remove(link)
		if err := os.Symlink("/bin/false", link); err != nil {
			t.Fatal(err)
		}
		d3, _, err := layers.ComputeTreeDigest(t3)
		if err != nil {
			t.Fatal(err)
		}
		if d3 == d1 {
			t.Fatal("expected symlink target change to alter tree digest")
		}
	})

	if runtime.GOOS == "linux" {
		t.Run("xattr modification changes digest", func(t *testing.T) {
			t3 := t.TempDir()
			populateSampleTree(t, t3, false)
			target := filepath.Join(t3, "usr/bin/hello")
			if err := unix.Lsetxattr(target, "user.strata.tag", []byte("v1"), 0); err != nil {
				if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
					t.Skip("filesystem does not support user xattrs")
				}
				t.Fatalf("Lsetxattr: %v", err)
			}
			d3, _, err := layers.ComputeTreeDigest(t3)
			if err != nil {
				t.Fatal(err)
			}
			if d3 == d1 {
				t.Fatal("expected xattr addition to alter tree digest")
			}
		})
	}
}

func TestLayerSealVerifyDedupAndTamperRefusal(t *testing.T) {
	ctx := context.Background()
	ls, db := openTestLayerStore(t, true)

	stage1, err := ls.NewStage("base")
	if err != nil {
		t.Fatalf("NewStage: %v", err)
	}
	populateSampleTree(t, stage1.DiffDir, false)
	meta, err := ls.Seal(ctx, stage1, layers.SealInput{
		Name:    "ubuntu-24.04",
		Version: "1.0.0",
		Kind:    layers.KindBase,
		Labels:  map[string]string{"arch": "amd64"},
		SBOM: layers.SBOM{
			Format:   "dpkg-query",
			Packages: []layers.Package{{Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "amd64"}},
		},
	})
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if err := layers.ValidateDigest(meta.Digest); err != nil {
		t.Fatalf("invalid digest returned: %v", err)
	}

	// Verify immutable 0555 permissions on layer dir and diff dir.
	layerRoot := filepath.Join(ls.LayersDir(), meta.Digest)
	if st, err := os.Lstat(layerRoot); err != nil || st.Mode().Perm() != 0o555 {
		t.Fatalf("expected 0555 layer root, got err=%v mode=%v", err, st.Mode().Perm())
	}
	diffDir, err := ls.DiffDir(meta.Digest)
	if err != nil {
		t.Fatalf("DiffDir: %v", err)
	}
	if st, err := os.Lstat(diffDir); err != nil || st.Mode().Perm() != 0o555 {
		t.Fatalf("expected 0555 diff dir, got err=%v mode=%v", err, st.Mode().Perm())
	}

	// Verify SQLite mirror matches.
	var dbName string
	if err := db.DB().QueryRowContext(ctx, `SELECT name FROM layers WHERE digest = ?`, meta.Digest).Scan(&dbName); err != nil {
		t.Fatalf("query db layer: %v", err)
	}
	if dbName != "ubuntu-24.04" {
		t.Fatalf("expected db name ubuntu-24.04, got %q", dbName)
	}

	// Sealing identical content again deduplicates cleanly.
	stage2, err := ls.NewStage("base-dup")
	if err != nil {
		t.Fatalf("NewStage dup: %v", err)
	}
	populateSampleTree(t, stage2.DiffDir, true)
	metaDup, err := ls.Seal(ctx, stage2, layers.SealInput{
		Name:    "ubuntu-24.04",
		Version: "1.0.0",
		Kind:    layers.KindBase,
	})
	if err != nil {
		t.Fatalf("Seal duplicate: %v", err)
	}
	if metaDup.Digest != meta.Digest {
		t.Fatalf("expected deduplicated digest %s, got %s", meta.Digest, metaDup.Digest)
	}

	if _, err := ls.VerifyFast(ctx, meta.Digest); err != nil {
		t.Fatalf("VerifyFast clean: %v", err)
	}
	if _, err := ls.VerifyFull(ctx, meta.Digest); err != nil {
		t.Fatalf("VerifyFull clean: %v", err)
	}

	// Negative tests against invalid digests & tampering.
	t.Run("reject traversal digest", func(t *testing.T) {
		if err := layers.ValidateDigest("../deadbeef"); !errors.Is(err, layers.ErrInvalidDigest) {
			t.Fatalf("expected ErrInvalidDigest, got %v", err)
		}
		if _, err := ls.DiffDir("../etc/passwd"); !errors.Is(err, layers.ErrInvalidDigest) {
			t.Fatalf("expected DiffDir ErrInvalidDigest, got %v", err)
		}
	})

	t.Run("reject tampered file content in VerifyFast and VerifyFull", func(t *testing.T) {
		// Copy layer into isolated store to mutate safely without corrupting original test fixtures.
		isoStore, _ := openTestLayerStore(t, false)
		st, err := isoStore.NewStage("tamper-file")
		if err != nil {
			t.Fatal(err)
		}
		populateSampleTree(t, st.DiffDir, false)
		m, err := isoStore.Seal(ctx, st, layers.SealInput{Name: "t", Version: "1", Kind: layers.KindBase})
		if err != nil {
			t.Fatal(err)
		}
		dDir, _ := isoStore.DiffDir(m.Digest)
		target := filepath.Join(dDir, "etc/os-release")
		time.Sleep(5 * time.Millisecond)
		if err := os.Chmod(target, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("ID=evil\nVERSION_ID=\"24.04\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := isoStore.VerifyFast(ctx, m.Digest); !errors.Is(err, layers.ErrTampered) {
			t.Fatalf("expected VerifyFast ErrTampered, got %v", err)
		}
		if _, err := isoStore.VerifyFull(ctx, m.Digest); !errors.Is(err, layers.ErrTampered) {
			t.Fatalf("expected VerifyFull ErrTampered, got %v", err)
		}
	})

	t.Run("reject writable diff permissions", func(t *testing.T) {
		isoStore, _ := openTestLayerStore(t, false)
		st, _ := isoStore.NewStage("tamper-perm")
		populateSampleTree(t, st.DiffDir, false)
		m, err := isoStore.Seal(ctx, st, layers.SealInput{Name: "t", Version: "1", Kind: layers.KindBase})
		if err != nil {
			t.Fatal(err)
		}
		lDir := filepath.Join(isoStore.LayersDir(), m.Digest)
		_ = os.Chmod(lDir, 0o755)
		_ = os.Chmod(filepath.Join(lDir, "diff"), 0o755)
		_ = os.Chmod(lDir, 0o555)
		if _, err := isoStore.VerifyFast(ctx, m.Digest); !errors.Is(err, layers.ErrTampered) {
			t.Fatalf("expected ErrTampered on writable diff, got %v", err)
		}
	})

	t.Run("reject missing .sealed marker and symlinked meta.json", func(t *testing.T) {
		isoStore, _ := openTestLayerStore(t, false)
		st, _ := isoStore.NewStage("tamper-marker")
		populateSampleTree(t, st.DiffDir, false)
		m, err := isoStore.Seal(ctx, st, layers.SealInput{Name: "t", Version: "1", Kind: layers.KindBase})
		if err != nil {
			t.Fatal(err)
		}
		lDir := filepath.Join(isoStore.LayersDir(), m.Digest)
		_ = os.Chmod(lDir, 0o755)
		if err := os.Remove(filepath.Join(lDir, ".sealed")); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(lDir, 0o555)
		if _, err := isoStore.VerifyFast(ctx, m.Digest); !errors.Is(err, layers.ErrUnsealed) {
			t.Fatalf("expected ErrUnsealed when .sealed removed, got %v", err)
		}

		// Replace meta.json with tampered file after restoring .sealed.
		iso2, _ := openTestLayerStore(t, false)
		st2, _ := iso2.NewStage("tamper-meta")
		populateSampleTree(t, st2.DiffDir, false)
		m2, err := iso2.Seal(ctx, st2, layers.SealInput{Name: "t", Version: "1", Kind: layers.KindBase})
		if err != nil {
			t.Fatal(err)
		}
		lDir2 := filepath.Join(iso2.LayersDir(), m2.Digest)
		_ = os.Chmod(lDir2, 0o755)
		metaPath := filepath.Join(lDir2, "meta.json")
		raw, _ := os.ReadFile(metaPath)
		_ = os.Chmod(metaPath, 0o644)
		_ = os.WriteFile(metaPath, bytes.ReplaceAll(raw, []byte(`"t"`), []byte(`"evil"`)), 0o444)
		_ = os.Chmod(lDir2, 0o555)
		if _, err := iso2.VerifyFast(ctx, m2.Digest); !errors.Is(err, layers.ErrTampered) {
			t.Fatalf("expected ErrTampered on modified meta.json, got %v", err)
		}

		// Replace meta.json with symlink -> openat2 RESOLVE_NO_SYMLINKS refuses!
		_ = os.Chmod(lDir2, 0o755)
		_ = os.Remove(metaPath)
		_ = os.Symlink("/etc/passwd", metaPath)
		_ = os.Chmod(lDir2, 0o555)
		if _, err := iso2.VerifyFast(ctx, m2.Digest); !errors.Is(err, layers.ErrTampered) {
			t.Fatalf("expected ErrTampered on symlinked meta.json, got %v", err)
		}
	})
}

func TestLayerGCRespectsImageReferences(t *testing.T) {
	ctx := context.Background()
	ls, db := openTestLayerStore(t, true)

	// Layer A: referenced by an image in SQLite.
	stA, _ := ls.NewStage("a")
	_ = os.WriteFile(filepath.Join(stA.DiffDir, "a.txt"), []byte("layer-a"), 0o644)
	metaA, err := ls.Seal(ctx, stA, layers.SealInput{Name: "base", Version: "1.0.0", Kind: layers.KindBase})
	if err != nil {
		t.Fatal(err)
	}

	// Layer B: explicitly passed via keepDigests.
	stB, _ := ls.NewStage("b")
	_ = os.WriteFile(filepath.Join(stB.DiffDir, "b.txt"), []byte("layer-b"), 0o644)
	metaB, err := ls.Seal(ctx, stB, layers.SealInput{Name: "go", Version: "1.0.0", Kind: layers.KindToolchain})
	if err != nil {
		t.Fatal(err)
	}

	// Layer C: unreferenced orphan.
	stC, _ := ls.NewStage("c")
	_ = os.WriteFile(filepath.Join(stC.DiffDir, "c.txt"), []byte("layer-c"), 0o644)
	metaC, err := ls.Seal(ctx, stC, layers.SealInput{Name: "rust", Version: "1.0.0", Kind: layers.KindToolchain})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := db.DB().ExecContext(ctx,
		`INSERT INTO images(id, name, version, base_digest, layers_json, created_at) VALUES(?, ?, ?, ?, ?, ?)`,
		"img-1", "ubuntu-24.04", "1.0.0", metaA.Digest, `["`+metaA.Digest+`"]`, time.Now().UnixNano(),
	); err != nil {
		t.Fatalf("insert test image row: %v", err)
	}

	if err := ls.Delete(ctx, metaA.Digest, nil); !errors.Is(err, layers.ErrInUse) {
		t.Fatalf("expected Delete on referenced layer to fail with ErrInUse, got %v", err)
	}

	deleted, err := ls.GC(ctx, map[string]struct{}{metaB.Digest: {}})
	if err != nil {
		t.Fatalf("GC: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != metaC.Digest {
		t.Fatalf("expected only %s to be deleted by GC, got %v", metaC.Digest, deleted)
	}

	listed, err := ls.List(ctx)
	if err != nil {
		t.Fatalf("List after GC: %v", err)
	}
	if len(listed) != 2 {
		t.Fatalf("expected 2 remaining layers, got %d", len(listed))
	}
}
