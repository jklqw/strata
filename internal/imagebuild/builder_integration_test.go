//go:build integration

package imagebuild_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/imagebuild"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/testharness"
)

func TestBaseBuilderLiveVM(t *testing.T) {
	h := testharness.Require(t)

	dataRoot := os.Getenv("STRATA_DATA_DIR")
	if dataRoot == "" {
		dataRoot = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(dataRoot, "strata-s023-itest-*")
	if err != nil {
		t.Fatalf("mkdtemp under %s: %v", dataRoot, err)
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", workRoot).Run()
		_ = os.RemoveAll(workRoot)
	})

	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(workRoot, "layers"),
		TmpDir:    filepath.Join(workRoot, "tmp"),
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(workRoot, "images"),
		LayerStore: ls,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}

	cacheRoot := filepath.Join(dataRoot, "cache", "itest-build")
	b, err := imagebuild.NewBuilder(imagebuild.BuilderOptions{
		LayerStore: ls,
		Registry:   reg,
		CacheDir:   cacheRoot,
		TmpDir:     filepath.Join(workRoot, "tmp"),
	})
	if err != nil {
		t.Fatalf("NewBuilder: %v", err)
	}

	rec := imagebuild.Recipe{
		APIVersion: imagebuild.RecipeAPIVersion,
		Kind:       layers.KindBase,
		Name:       "ubuntu-minbase-smoke",
		Version:    "1.0.0",
		Arch:       runtime.GOARCH,
		Base: &imagebuild.BaseSpec{
			Suite:      "noble",
			Variant:    "minbase",
			Mirror:     "http://archive.ubuntu.com/ubuntu",
			Components: []string{"main"},
			Packages:   []string{"iputils-ping", "ca-certificates"},
			StripCaps:  []string{"/usr/bin/ping"},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()

	res, err := b.BuildBase(ctx, rec, imagebuild.BuildOptions{Register: true})
	if err != nil {
		t.Fatalf("BuildBase live VM: %v", err)
	}
	if res.CacheHit {
		t.Fatal("expected initial build CacheHit=false")
	}
	if res.Image == nil || res.Image.Reference() != "ubuntu-minbase-smoke@1.0.0" {
		t.Fatalf("expected registered image, got %+v", res.Image)
	}
	if len(res.Layer.SBOM.Packages) == 0 {
		t.Fatal("expected non-empty dpkg SBOM from live mmdebstrap rootfs")
	}

	diffDir, err := ls.DiffDir(res.Layer.Digest)
	if err != nil {
		t.Fatal(err)
	}
	pingPath := filepath.Join(diffDir, "usr", "bin", "ping")
	if _, err := unix.Lgetxattr(pingPath, "security.capability", nil); err != unix.ENODATA {
		t.Fatalf("expected security.capability stripped from ping (ENODATA), got err=%v", err)
	}
	if raw, err := os.ReadFile(filepath.Join(diffDir, "etc/dpkg/dpkg.cfg.d/99mmdebstrap")); err == nil {
		if strings.Contains(string(raw), "force-unsafe-io") {
			t.Fatalf("force-unsafe-io leaked into sealed layer: %q", string(raw))
		}
	}

	// Second call must hit cache immediately.
	res2, err := b.BuildBase(ctx, rec, imagebuild.BuildOptions{Register: true})
	if err != nil {
		t.Fatalf("cached BuildBase: %v", err)
	}
	if !res2.CacheHit || res2.Layer.Digest != res.Layer.Digest {
		t.Fatalf("expected cache hit with identical digest %s", res.Layer.Digest)
	}

	h.AssertClean(t)
}
