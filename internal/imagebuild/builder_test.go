package imagebuild

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
)

type recordedCall struct {
	name string
	env  []string
	args []string
}

type mockRunner struct {
	calls []recordedCall
	fn    func(ctx context.Context, name string, env []string, args ...string) ([]byte, error)
}

func (m *mockRunner) Run(ctx context.Context, name string, env []string, args ...string) ([]byte, error) {
	m.calls = append(m.calls, recordedCall{
		name: name,
		env:  slices.Clone(env),
		args: slices.Clone(args),
	})
	if m.fn != nil {
		return m.fn(ctx, name, env, args...)
	}
	return nil, nil
}

func setupTestEnv(t *testing.T) (root string, ls *layers.Store, reg *images.Registry) {
	t.Helper()
	root = t.TempDir()
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", root).Run()
	})

	reqRoot := false
	var err error
	ls, err = layers.NewStore(layers.Options{
		LayersDir:        filepath.Join(root, "layers"),
		TmpDir:           filepath.Join(root, "tmp"),
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	reg, err = images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(root, "images"),
		LayerStore: ls,
	})
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	return root, ls, reg
}

func sampleBaseRecipe() Recipe {
	return Recipe{
		APIVersion: RecipeAPIVersion,
		Kind:       layers.KindBase,
		Name:       "ubuntu-test",
		Version:    "1.0.0",
		Arch:       "amd64",
		Base: &BaseSpec{
			Suite:             "noble",
			Mirror:            "http://archive.ubuntu.com/ubuntu",
			Packages:          []string{"iputils-ping", "ca-certificates"},
			StripCaps:         []string{"/usr/bin/ping"},
			InstallStrataInit: true,
		},
		Labels: map[string]string{"os": "ubuntu"},
	}
}

func writeFakeELF(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, "strata-init")
	data := append([]byte{0x7f, 'E', 'L', 'F'}, []byte(content)...)
	if err := os.WriteFile(p, data, 0o755); err != nil {
		t.Fatalf("write fake elf: %v", err)
	}
	return p
}

func TestRecipeValidationAndNegativeCases(t *testing.T) {
	validYAML := `
api_version: strata.image/v1
kind: base
name: ubuntu-24.04
version: 1.0.0
arch: amd64
base:
  suite: noble
  mirror: http://archive.ubuntu.com/ubuntu
  packages:
    - bash
    - iputils-ping
  strip_caps:
    - /usr/bin/ping
  install_strata_init: true
`
	rec, err := ParseRecipe([]byte(validYAML))
	if err != nil {
		t.Fatalf("ParseRecipe(valid): %v", err)
	}
	if rec.Base.Variant != "minbase" || rec.Base.Locale != "C.UTF-8" || rec.Base.StrataInitContainer != "/sbin/strata-init" {
		t.Fatalf("unexpected defaults: %+v", rec.Base)
	}

	negatives := []struct {
		name string
		yaml string
	}{
		{
			name: "bad api_version",
			yaml: "api_version: v2\nkind: base\nname: x\nversion: 1.0.0\n",
		},
		{
			name: "traversal in name",
			yaml: "api_version: strata.image/v1\nkind: base\nname: ../evil\nversion: 1.0.0\n",
		},
		{
			name: "invalid mirror scheme",
			yaml: "api_version: strata.image/v1\nkind: base\nname: u\nversion: 1.0.0\nbase:\n  suite: noble\n  mirror: file:///etc/passwd\n",
		},
		{
			name: "traversal in strip_caps",
			yaml: "api_version: strata.image/v1\nkind: base\nname: u\nversion: 1.0.0\nbase:\n  suite: noble\n  mirror: https://example.com\n  strip_caps:\n    - /usr/../../etc/shadow\n",
		},
		{
			name: "non-https toolchain url",
			yaml: "api_version: strata.image/v1\nkind: toolchain\nname: go\nversion: 1.27.4\ntoolchain:\n  target_dir: /opt/strata/toolchains/go\n  profile_d_name: strata-go.sh\n  artifacts:\n    - arch: amd64\n      url: http://insecure.example/go.tgz\n      sha256: " + strings.Repeat("a", 64) + "\n      sha256_source: official\n  install_commands: ['echo ok']\n",
		},
		{
			name: "toolchain target outside opt/strata/toolchains",
			yaml: "api_version: strata.image/v1\nkind: toolchain\nname: go\nversion: 1.27.4\ntoolchain:\n  target_dir: /usr/local/go\n  profile_d_name: strata-go.sh\n  install_commands: ['echo ok']\n",
		},
	}

	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseRecipe([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}

func TestBuilderRequiresRootHostEnvironment(t *testing.T) {
	_, ls, _ := setupTestEnv(t)
	b, err := NewBuilder(BuilderOptions{
		LayerStore:   ls,
		isRootFn:     func() bool { return false },
		requireLinux: false,
	})
	if err != nil {
		t.Fatalf("NewBuilder: %v", err)
	}
	if err := b.checkBuildEnv(); err == nil {
		// Default uses execCommandRunner (customRunner == false), so non-root must be rejected.
		t.Fatal("expected ErrHostEnvironment for non-root default runner")
	} else if !errors.Is(err, ErrHostEnvironment) {
		t.Fatalf("expected ErrHostEnvironment, got %v", err)
	}
}

func TestBuildBaseMockLifecycleCacheResumeAndCleanup(t *testing.T) {
	root, ls, reg := setupTestEnv(t)
	binDir := t.TempDir()
	initPath := writeFakeELF(t, binDir, "init-v1")

	unmounts := 0
	synced := 0
	runner := &mockRunner{
		fn: func(_ context.Context, name string, _ []string, args ...string) ([]byte, error) {
			switch name {
			case "mmdebstrap":
				if !slices.Contains(args, "--dpkgopt=force-unsafe-io") {
					return nil, errors.New("missing --dpkgopt=force-unsafe-io")
				}
				if !slices.Contains(args, "--skip=essential/unlink") || !slices.Contains(args, "--skip=cleanup/apt/cache") {
					return nil, errors.New("missing apt cache skip flags")
				}
				diffDir := args[len(args)-2]
				for _, rel := range []string{
					"usr/bin", "usr/sbin", "etc/dpkg/dpkg.cfg.d", "etc/apt/apt.conf.d",
					"var/lib/dpkg", "var/lib/apt/lists", "var/cache/apt/archives/partial", "home/stale",
				} {
					if err := os.MkdirAll(filepath.Join(diffDir, rel), 0o755); err != nil {
						return nil, err
					}
				}
				if err := os.Symlink("usr/sbin", filepath.Join(diffDir, "sbin")); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(diffDir, "usr/bin/ping"), []byte("ping-bin"), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(diffDir, "etc/dpkg/dpkg.cfg.d/99mmdebstrap"), []byte("force-unsafe-io\nno-debsig\n"), 0o644); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(diffDir, "etc/apt/apt.conf.d/99mmdebstrap"), []byte("Acquire::ForceIPv4 \"true\";\nAcquire::Retries \"3\";\nAcquire::http::Timeout \"30\";\n"), 0o644); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(diffDir, "var/cache/apt/archives/fake.deb"), []byte("deb"), 0o644); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(diffDir, "var/lib/dpkg/status"), []byte(
					"Package: iputils-ping\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3:20240117-1\n\n"+
						"Package: dpkg\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.22.6ubuntu6\n\n",
				), 0o644); err != nil {
					return nil, err
				}
				return []byte("I: mmdebstrap ok"), nil
			case "setcap":
				return []byte("File '/usr/bin/ping' has no capablity to remove"), errors.New("exit status 1")
			default:
				return nil, nil
			}
		},
	}

	b, err := NewBuilder(BuilderOptions{
		LayerStore:       ls,
		Registry:         reg,
		CacheDir:         filepath.Join(root, "cache/build"),
		StrataInitBinary: initPath,
		Runner:           runner,
		isRootFn:         func() bool { return true },
		isMountedFn:      func(string) (bool, error) { return true, nil },
		unmountFn: func(string) error {
			unmounts++
			return nil
		},
		syncFn:      func() { synced++ },
		verifyCapFn: func(string) (bool, error) { return false, nil },
	})
	if err != nil {
		t.Fatalf("NewBuilder: %v", err)
	}

	ctx := context.Background()
	rec := sampleBaseRecipe()
	res, err := b.BuildBase(ctx, rec, BuildOptions{Register: true})
	if err != nil {
		t.Fatalf("BuildBase: %v", err)
	}
	if res.CacheHit {
		t.Fatal("expected initial build CacheHit=false")
	}
	if res.Image == nil || res.Image.Reference() != "ubuntu-test@1.0.0" {
		t.Fatalf("unexpected image registration: %+v", res.Image)
	}
	if synced != 1 {
		t.Fatalf("expected syncFn called once before Seal, got %d", synced)
	}
	if unmounts == 0 {
		t.Fatal("expected unmountFn to run after mmdebstrap")
	}

	diffDir, err := ls.DiffDir(res.Layer.Digest)
	if err != nil {
		t.Fatal(err)
	}
	dpkgCfg, err := os.ReadFile(filepath.Join(diffDir, "etc/dpkg/dpkg.cfg.d/99mmdebstrap"))
	if err != nil {
		t.Fatalf("read 99mmdebstrap: %v", err)
	}
	if strings.Contains(string(dpkgCfg), "force-unsafe-io") || !strings.Contains(string(dpkgCfg), "no-debsig") {
		t.Fatalf("unexpected 99mmdebstrap content: %q", string(dpkgCfg))
	}
	if _, err := os.Stat(filepath.Join(diffDir, "etc/apt/apt.conf.d/99mmdebstrap")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected temporary apt 99mmdebstrap removed, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(diffDir, "var/cache/apt/archives/fake.deb")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected temporary deb removed from archives, err=%v", err)
	}
	homeEntries, err := os.ReadDir(filepath.Join(diffDir, "home"))
	if err != nil || len(homeEntries) != 0 {
		t.Fatalf("expected empty /home, entries=%v err=%v", homeEntries, err)
	}
	initInstalled, err := os.ReadFile(filepath.Join(diffDir, "usr/sbin/strata-init"))
	if err != nil || !strings.HasSuffix(string(initInstalled), "init-v1") {
		t.Fatalf("expected strata-init installed via /sbin -> usr/sbin, got %q err=%v", string(initInstalled), err)
	}
	if len(res.Layer.SBOM.Packages) < 2 {
		t.Fatalf("expected SBOM packages populated, got %+v", res.Layer.SBOM.Packages)
	}

	// Second build hits cache without invoking mmdebstrap again.
	callsBefore := len(runner.calls)
	res2, err := b.BuildBase(ctx, rec, BuildOptions{Register: true})
	if err != nil {
		t.Fatalf("cached BuildBase: %v", err)
	}
	if !res2.CacheHit || res2.Layer.Digest != res.Layer.Digest {
		t.Fatalf("expected cache hit with identical digest %s, got hit=%v digest=%s", res.Layer.Digest, res2.CacheHit, res2.Layer.Digest)
	}
	if len(runner.calls) != callsBefore {
		t.Fatalf("expected 0 runner calls on cache hit, got %d", len(runner.calls)-callsBefore)
	}

	// Changing strata-init binary invalidates CacheKey and triggers fresh build.
	initV2 := writeFakeELF(t, binDir, "init-v2")
	res3, err := b.BuildBase(ctx, rec, BuildOptions{StrataInitBinary: initV2})
	if err != nil {
		t.Fatalf("rebuilt BuildBase with new strata-init: %v", err)
	}
	if res3.CacheHit || res3.CacheKey == res.CacheKey || res3.Layer.Digest == res.Layer.Digest {
		t.Fatalf("expected cache invalidation and new digest on strata-init update")
	}
}

func TestBuildBaseResumesAfterPostMmdebstrapFailure(t *testing.T) {
	root, ls, _ := setupTestEnv(t)
	initPath := writeFakeELF(t, t.TempDir(), "init-resume")

	mmCount := 0
	failSetcap := true
	runner := &mockRunner{
		fn: func(_ context.Context, name string, _ []string, args ...string) ([]byte, error) {
			switch name {
			case "mmdebstrap":
				mmCount++
				diffDir := args[len(args)-2]
				for _, rel := range []string{"usr/bin", "sbin", "var/lib/dpkg"} {
					if err := os.MkdirAll(filepath.Join(diffDir, rel), 0o755); err != nil {
						return nil, err
					}
				}
				if err := os.WriteFile(filepath.Join(diffDir, "usr/bin/ping"), []byte("ping"), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(filepath.Join(diffDir, "var/lib/dpkg/status"), []byte("Package: base-files\nStatus: install ok installed\nArchitecture: amd64\nVersion: 13\n\n"), 0o644); err != nil {
					return nil, err
				}
				return nil, nil
			case "setcap":
				if failSetcap {
					return []byte("transient cap error"), errors.New("setcap failed")
				}
				return nil, nil
			default:
				return nil, nil
			}
		},
	}

	b, err := NewBuilder(BuilderOptions{
		LayerStore:       ls,
		CacheDir:         filepath.Join(root, "cache/build"),
		StrataInitBinary: initPath,
		Runner:           runner,
		isRootFn:         func() bool { return true },
		isMountedFn:      func(string) (bool, error) { return false, nil },
		unmountFn:        func(string) error { return nil },
		syncFn:           func() {},
		verifyCapFn:      func(string) (bool, error) { return false, nil },
	})
	if err != nil {
		t.Fatalf("NewBuilder: %v", err)
	}

	ctx := context.Background()
	rec := sampleBaseRecipe()
	if _, err := b.BuildBase(ctx, rec, BuildOptions{}); err == nil {
		t.Fatal("expected first attempt to fail on setcap")
	}
	if mmCount != 1 {
		t.Fatalf("expected mmdebstrap called once, got %d", mmCount)
	}

	// Second attempt after fixing transient failure should resume without re-running mmdebstrap.
	failSetcap = false
	res, err := b.BuildBase(ctx, rec, BuildOptions{})
	if err != nil {
		t.Fatalf("resumed BuildBase: %v", err)
	}
	if !res.Resumed {
		t.Fatal("expected Resumed=true on second attempt")
	}
	if mmCount != 1 {
		t.Fatalf("expected mmdebstrap skipped on resume (mmCount=1), got %d", mmCount)
	}
}
