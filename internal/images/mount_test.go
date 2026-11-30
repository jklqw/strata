package images_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
)

func TestRegistryPrepareMountAndTamperRefusal(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	root := t.TempDir()
	reqRoot := false
	ls, err := layers.NewStore(layers.Options{
		LayersDir:        filepath.Join(root, "layers"),
		TmpDir:           filepath.Join(root, "tmp"),
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})

	var alerts atomic.Int32
	verifier := layers.NewMountVerifier(ls, func(_ context.Context, _ string, _ error) {
		alerts.Add(1)
	})

	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(root, "images"),
		LayerStore: ls,
		Verifier:   verifier,
	})
	if err != nil {
		t.Fatal(err)
	}

	sealTree := func(name, version string, kind layers.Kind, relFile, body string) layers.Meta {
		st, err := ls.NewStage(name)
		if err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(st.DiffDir, relFile)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		m, err := ls.Seal(ctx, st, layers.SealInput{Name: name, Version: version, Kind: kind})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	base := sealTree("ubuntu-24.04", "1.0.0", layers.KindBase, "etc/os-release", "24.04\n")
	goOld := sealTree("go", "1.26.0", layers.KindToolchain, "opt/strata/toolchains/go/bin/go", "go1.26\n")
	goNew := sealTree("go", "1.27.4", layers.KindToolchain, "opt/strata/toolchains/go/bin/go", "go1.27.4\n")
	rust := sealTree("rust", "1.100.1", layers.KindToolchain, "opt/strata/toolchains/rust/bin/rustc", "rustc\n")

	if _, err := reg.Register(ctx, images.RegisterInput{
		Name:         "ubuntu-24.04",
		Version:      "1.0.0",
		LayerDigests: []string{base.Digest},
	}); err != nil {
		t.Fatal(err)
	}

	// Unpinned toolchain "go" selects highest semver (1.27.4 over 1.26.0).
	stack, err := reg.PrepareMount(ctx, "ubuntu-24.04", "go", "rust")
	if err != nil {
		t.Fatalf("PrepareMount: %v", err)
	}
	if len(stack) != 3 || stack[0].Digest != base.Digest || stack[1].Digest != goNew.Digest || stack[2].Digest != rust.Digest {
		t.Fatalf("unexpected resolved mount stack (goOld=%s): %+v", goOld.Digest, stack)
	}
	if verifier.VerifyCalls() != 3 || verifier.CacheHits() != 0 {
		t.Fatalf("unexpected verify counters after first PrepareMount: calls=%d hits=%d", verifier.VerifyCalls(), verifier.CacheHits())
	}

	// Second PrepareMount must be served cleanly from daemon mount cache.
	if _, err := reg.PrepareMount(ctx, "ubuntu-24.04@1.0.0", "go@1.27.4", "rust"); err != nil {
		t.Fatalf("second PrepareMount: %v", err)
	}
	if verifier.VerifyCalls() != 3 || verifier.CacheHits() != 3 {
		t.Fatalf("unexpected verify counters after second PrepareMount: calls=%d hits=%d", verifier.VerifyCalls(), verifier.CacheHits())
	}

	// Exceeding MaxLayers (10) rejected.
	var tooMany []string
	for i := 0; i < images.MaxLayers; i++ {
		m := sealTree(fmt.Sprintf("tc-%d", i), "1.0.0", layers.KindToolchain, fmt.Sprintf("opt/strata/toolchains/tc-%d/bin/t", i), "x")
		tooMany = append(tooMany, m.Name)
	}
	if _, err := reg.PrepareMount(ctx, "ubuntu-24.04", tooMany...); !errors.Is(err, images.ErrTooManyLayers) {
		t.Fatalf("expected ErrTooManyLayers for >10 stack, got %v", err)
	}

	// Tamper go@1.27.4 layer on disk, reset daemon verifier, and prove PrepareMount refuses mount.
	goDiff, _ := ls.DiffDir(goNew.Digest)
	goBin := filepath.Join(goDiff, "opt/strata/toolchains/go/bin/go")
	time.Sleep(5 * time.Millisecond)
	_ = os.Chmod(goBin, 0o755)
	if err := os.WriteFile(goBin, []byte("evil-go\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	verifier.Reset()

	if _, err := reg.PrepareMount(ctx, "ubuntu-24.04", "go", "rust"); !errors.Is(err, layers.ErrTampered) {
		t.Fatalf("expected PrepareMount ErrTampered on tampered toolchain layer, got %v", err)
	}
	if alerts.Load() != 1 {
		t.Fatalf("expected 1 tamper alert, got %d", alerts.Load())
	}
}
