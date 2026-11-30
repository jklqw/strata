package imagebuild

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jklqw/strata/internal/layers"
)

func TestUbuntu2404BaseRecipeContract(t *testing.T) {
	recipePath := filepath.Join("..", "..", "images", "base", "ubuntu-24.04.yaml")
	r, err := LoadRecipe(recipePath)
	if err != nil {
		t.Fatalf("LoadRecipe(%s): %v", recipePath, err)
	}
	if r.Kind != layers.KindBase {
		t.Fatalf("Kind = %q, want %q", r.Kind, layers.KindBase)
	}
	if r.Name != "ubuntu-24.04" || r.Version != "1.0.1" || r.ImageName != "ubuntu-24.04" {
		t.Fatalf("unexpected recipe identity: %+v", r)
	}
	if r.Base == nil {
		t.Fatal("expected non-nil Base spec")
	}
	if r.Base.Suite != "noble" {
		t.Fatalf("Suite = %q, want noble", r.Base.Suite)
	}
	if r.Base.Locale != "C.UTF-8" {
		t.Fatalf("Locale = %q, want C.UTF-8", r.Base.Locale)
	}
	if !r.Base.InstallStrataInit || r.Base.StrataInitContainer != "/sbin/strata-init" {
		t.Fatalf("unexpected strata-init settings: install=%t path=%q", r.Base.InstallStrataInit, r.Base.StrataInitContainer)
	}
	if !slices.Contains(r.Base.StripCaps, "/usr/bin/ping") {
		t.Fatalf("StripCaps = %v, must contain /usr/bin/ping", r.Base.StripCaps)
	}

	requiredPackages := []string{
		"apt",
		"gpgv",
		"ubuntu-keyring",
		"build-essential",
		"git",
		"curl",
		"wget",
		"ca-certificates",
		"openssh-client",
		"sudo",
		"nano",
		"vim-tiny",
		"tmux",
		"htop",
		"jq",
		"ripgrep",
		"unzip",
		"zip",
		"less",
		"locales",
		"tzdata",
		"procps",
		"iproute2",
		"iputils-ping",
		"dnsutils",
		"net-tools",
		"python3",
		"man-db",
	}
	for _, pkg := range requiredPackages {
		if !slices.Contains(r.Base.Packages, pkg) {
			t.Fatalf("ubuntu-24.04 recipe missing required section-8 package %q", pkg)
		}
	}

	// Verify mocked Builder execution against the production recipe.
	root, ls, reg := setupTestEnv(t)
	fakeInit := writeFakeELF(t, t.TempDir(), "placeholder-init")

	runner := &mockRunner{
		fn: func(_ context.Context, name string, _ []string, args ...string) ([]byte, error) {
			if name == "mmdebstrap" {
				diffDir := args[len(args)-2]
				for _, rel := range []string{"usr/bin", "usr/sbin", "var/lib/dpkg", "var/lib/apt/lists", "var/cache/apt/archives/partial", "home"} {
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
				if err := os.WriteFile(filepath.Join(diffDir, "var/lib/dpkg/status"), []byte("Package: iputils-ping\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3:20240117-1\n\n"), 0o644); err != nil {
					return nil, err
				}
			}
			return nil, nil
		},
	}
	b, err := NewBuilder(BuilderOptions{
		LayerStore:       ls,
		Registry:         reg,
		CacheDir:         filepath.Join(root, "cache/build"),
		StrataInitBinary: fakeInit,
		Runner:           runner,
		isRootFn:         func() bool { return true },
		mountBindFn:      func(string, string) error { return nil },
		unmountFn:        func(string) error { return nil },
		isMountedFn:      func(string) (bool, error) { return false, nil },
		syncFn:           func() {},
		verifyCapFn:      func(string) (bool, error) { return false, nil },
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := b.Build(t.Context(), r, BuildOptions{Register: true})
	if err != nil {
		t.Fatalf("Build(ubuntu-24.04): %v", err)
	}
	if res.Image == nil || res.Image.Name != "ubuntu-24.04" || res.Image.Version != "1.0.1" {
		t.Fatalf("unexpected image result: %+v", res.Image)
	}

	var sawMmdebstrap, sawSetcap bool
	for _, call := range runner.calls {
		switch call.name {
		case "mmdebstrap":
			sawMmdebstrap = true
			joined := strings.Join(call.args, " ")
			if !strings.Contains(joined, "--dpkgopt=force-unsafe-io") {
				t.Fatalf("expected --dpkgopt=force-unsafe-io in %v", call.args)
			}
			for _, pkg := range requiredPackages {
				if !strings.Contains(joined, pkg) {
					t.Fatalf("mmdebstrap args missing package %q", pkg)
				}
			}
		case "setcap":
			if len(call.args) >= 2 && call.args[0] == "-r" && strings.HasSuffix(call.args[1], "/usr/bin/ping") {
				sawSetcap = true
			}
		}
	}
	if !sawMmdebstrap || !sawSetcap {
		t.Fatalf("expected mmdebstrap (%t) and setcap -r (%t) calls", sawMmdebstrap, sawSetcap)
	}
	diffDir, err := ls.DiffDir(res.Layer.Digest)
	if err != nil {
		t.Fatal(err)
	}
	initTarget := filepath.Join(diffDir, "sbin", "strata-init")
	info, err := os.Stat(initTarget)
	if err != nil {
		t.Fatalf("stat %s: %v", initTarget, err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable strata-init, mode=%o", info.Mode().Perm())
	}
}
