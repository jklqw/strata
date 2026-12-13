//go:build integration && linux

package imagebuild

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/store"
)

var (
	sharedBaseOnce   sync.Once
	sharedBaseRoot   string
	sharedBaseDB     *store.Store
	sharedBaseStore  *layers.Store
	sharedBaseReg    *images.Registry
	sharedBaseResult BuildResult
	sharedBaseInit   string
	errSharedBase    error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if sharedBaseDB != nil {
		_ = sharedBaseDB.Close()
	}
	if os.Getenv("STRATA_ITEST_CLEAN") == "1" && sharedBaseRoot != "" {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", sharedBaseRoot).Run()
		_ = os.RemoveAll(sharedBaseRoot)
	}
	os.Exit(code)
}

func requirePrivilegedVM(t *testing.T) {
	t.Helper()
	if os.Getenv("STRATA_ITEST") != "1" {
		t.Skip("set STRATA_ITEST=1 inside strata-dev VM to run privileged image integration tests")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root inside strata-dev VM")
	}
}

// ensureSharedUbuntu2404Base builds (or reuses by deterministic recipe+strata-init CacheKey)
// the full ubuntu-24.04@1.0.0 base layer under /var/lib/strata/cache/itest-ubuntu2404 so S025,
// S026 toolchain composability, and repeated `make vm-test` runs avoid rebuilding 25 Debian packages
// from scratch on loopback XFS while automatically invalidating whenever recipe or strata-init changes.
func ensureSharedUbuntu2404Base(t *testing.T) (BuildResult, *layers.Store, *images.Registry, string) {
	t.Helper()
	requirePrivilegedVM(t)

	sharedBaseOnce.Do(func() {
		dataRoot := os.Getenv("STRATA_DATA_DIR")
		if dataRoot == "" {
			dataRoot = "/var/lib/strata"
		}
		root := filepath.Join(dataRoot, "cache", "itest-ubuntu2404")
		if err := os.MkdirAll(root, 0o700); err != nil {
			errSharedBase = fmt.Errorf("create shared base cache dir %q: %w", root, err)
			return
		}
		sharedBaseRoot = root

		ctx := context.Background()
		st, err := store.Open(ctx, filepath.Join(root, "strata.db"))
		if err != nil {
			errSharedBase = fmt.Errorf("open shared store: %w", err)
			return
		}
		sharedBaseDB = st

		ls, err := layers.NewStore(layers.Options{
			LayersDir: filepath.Join(root, "layers"),
			TmpDir:    filepath.Join(root, "tmp"),
			DB:        st,
		})
		if err != nil {
			errSharedBase = fmt.Errorf("init shared layer store: %w", err)
			return
		}
		reg, err := images.NewRegistry(images.Options{
			ImagesDir:  filepath.Join(root, "images"),
			LayerStore: ls,
			DB:         st,
		})
		if err != nil {
			errSharedBase = fmt.Errorf("init shared image registry: %w", err)
			return
		}

		initBin := filepath.Join(root, "strata-init")
		buildCmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w", "-o", initBin, "../../cmd/strata-init")
		buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			errSharedBase = fmt.Errorf("build static strata-init: %w: %s", err, string(out))
			return
		}

		recipe, err := LoadRecipe(filepath.Join("..", "..", "images", "base", "ubuntu-24.04.yaml"))
		if err != nil {
			errSharedBase = fmt.Errorf("load ubuntu-24.04 recipe: %w", err)
			return
		}

		b, err := NewBuilder(BuilderOptions{
			LayerStore:       ls,
			Registry:         reg,
			TmpDir:           filepath.Join(root, "tmp"),
			StrataInitBinary: initBin,
		})
		if err != nil {
			errSharedBase = fmt.Errorf("init shared builder: %w", err)
			return
		}

		force := os.Getenv("STRATA_ITEST_FORCE_REBUILD") == "1"
		res, err := b.Build(ctx, recipe, BuildOptions{
			ForceRebuild: force,
			Register:     false,
		})
		if err != nil {
			errSharedBase = fmt.Errorf("build ubuntu-24.04 base: %w", err)
			return
		}

		imgName := recipe.ImageName
		if imgName == "" {
			imgName = recipe.Name
		}
		m, err := reg.Register(ctx, images.RegisterInput{
			Name:         imgName,
			Version:      recipe.Version,
			LayerDigests: []string{res.Layer.Digest},
			Labels:       recipe.Labels,
			Overwrite:    true,
		})
		if err != nil {
			errSharedBase = fmt.Errorf("register ubuntu-24.04 base: %w", err)
			return
		}
		res.Image = &m

		sharedBaseStore = ls
		sharedBaseReg = reg
		sharedBaseResult = res
		sharedBaseInit = initBin
	})

	if errSharedBase != nil {
		t.Fatalf("shared ubuntu-24.04 base setup failed: %v", errSharedBase)
	}
	return sharedBaseResult, sharedBaseStore, sharedBaseReg, sharedBaseInit
}
