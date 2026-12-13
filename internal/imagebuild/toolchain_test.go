package imagebuild

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/layers"
)

func TestLoadAllToolchainRecipes(t *testing.T) {
	t.Parallel()

	matches, err := filepath.Glob(filepath.Join("..", "..", "images", "toolchains", "*.yaml"))
	if err != nil {
		t.Fatalf("glob toolchain recipes: %v", err)
	}
	if len(matches) < 4 {
		t.Fatalf("expected >= 4 toolchain recipes, got %d", len(matches))
	}

	for _, p := range matches {
		r, err := LoadRecipe(p)
		if err != nil {
			t.Fatalf("LoadRecipe(%s): %v", p, err)
		}
		if r.Kind != layers.KindToolchain || r.Toolchain == nil {
			t.Fatalf("%s: kind=%q, want toolchain", p, r.Kind)
		}
		if r.Toolchain.TargetDir != "/opt/strata/toolchains/"+r.Name {
			t.Fatalf("%s: target_dir=%q", p, r.Toolchain.TargetDir)
		}
		if r.Toolchain.ProfileDName != "strata-"+r.Name+".sh" {
			t.Fatalf("%s: profile_d_name=%q", p, r.Toolchain.ProfileDName)
		}
		for _, arch := range []string{"amd64", "arm64"} {
			rCopy := r
			rCopy.Arch = arch
			if err := rCopy.Validate(); err != nil {
				t.Fatalf("%s (%s): Validate failed: %v", p, arch, err)
			}
			arts, err := matchArtifactsForArch(rCopy.Toolchain.Artifacts, arch)
			if err != nil || len(arts) == 0 {
				t.Fatalf("%s (%s): matchArtifactsForArch failed: %v", p, arch, err)
			}
		}
	}
}

func makeTestTarGz(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{
			Name: name,
			Mode: 0o755,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

func newTestToolchainBuilder(t *testing.T, client *http.Client) (*Builder, *layers.Store) {
	t.Helper()
	root := t.TempDir()
	t.Cleanup(func() {
		_ = os.Chmod(filepath.Join(root, "layers"), 0o755)
		_ = filepath.WalkDir(filepath.Join(root, "layers"), func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	reqRoot := false
	ls, err := layers.NewStore(layers.Options{
		LayersDir:        filepath.Join(root, "layers"),
		TmpDir:           filepath.Join(root, "tmp"),
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewBuilder(BuilderOptions{
		LayerStore:   ls,
		CacheDir:     filepath.Join(root, "cache"),
		TmpDir:       filepath.Join(root, "tmp"),
		Runner:       execCommandRunner{},
		HTTPClient:   client,
		isRootFn:     func() bool { return false },
		syncFn:       func() {},
		requireLinux: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b, ls
}

func TestBuildToolchainHTTPSVerifyCacheAndSeal(t *testing.T) {
	t.Parallel()

	archiveBytes, archiveSHA := makeTestTarGz(t, map[string]string{
		"demo-1.0/bin/demo": "#!/bin/sh\necho demo-1.0.0\n",
	})

	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(archiveBytes)
	}))
	defer srv.Close()

	b, ls := newTestToolchainBuilder(t, srv.Client())
	recipe := Recipe{
		APIVersion: RecipeAPIVersion,
		Kind:       layers.KindToolchain,
		Name:       "demo",
		Version:    "1.0.0",
		Arch:       runtime.GOARCH,
		Toolchain: &ToolchainSpec{
			TargetDir:      "/opt/strata/toolchains/demo",
			ProfileDName:   "strata-demo.sh",
			ProfileDScript: `export PATH="/opt/strata/toolchains/demo/bin${PATH:+:${PATH}}"`,
			Artifacts: []ToolchainArtifact{
				{
					Arch:         runtime.GOARCH,
					URL:          srv.URL + "/demo-1.0.0.tar.gz",
					SHA256:       archiveSHA,
					SHA256Source: "test-harness",
					Filename:     "demo-1.0.0.tar.gz",
				},
			},
			InstallCommands: []string{
				`tar -xzf "${STRATA_DOWNLOAD_DIR}/${STRATA_ARCHIVE_0}" --strip-components=1 -C "${STRATA_TARGET_DIR}"`,
			},
		},
	}
	if recipe.Arch != "amd64" && recipe.Arch != "arm64" {
		recipe.Arch = "amd64"
		recipe.Toolchain.Artifacts[0].Arch = "amd64"
	}

	ctx := context.Background()
	res1, err := b.Build(ctx, recipe, BuildOptions{})
	if err != nil {
		t.Fatalf("first BuildToolchain failed: %v", err)
	}
	if res1.CacheHit {
		t.Fatalf("expected CacheHit=false on first build")
	}
	if hits.Load() != 1 {
		t.Fatalf("expected 1 HTTPS download, got %d", hits.Load())
	}
	if _, err := ls.VerifyFull(ctx, res1.Layer.Digest); err != nil {
		t.Fatalf("VerifyFull failed: %v", err)
	}

	diffDir, err := ls.DiffDir(res1.Layer.Digest)
	if err != nil {
		t.Fatal(err)
	}
	for _, mustExist := range []string{
		filepath.Join(diffDir, "opt", "strata", "toolchains", "demo", "bin", "demo"),
		filepath.Join(diffDir, "opt", "strata", "toolchains", "demo", "STRATA_TOOLCHAIN_VERSION"),
		filepath.Join(diffDir, "etc", "profile.d", "strata-demo.sh"),
	} {
		if _, err := os.Stat(mustExist); err != nil {
			t.Fatalf("missing expected toolchain file %s: %v", mustExist, err)
		}
	}

	// Second build must hit layer build cache with zero HTTP fetches.
	res2, err := b.Build(ctx, recipe, BuildOptions{})
	if err != nil {
		t.Fatalf("second BuildToolchain failed: %v", err)
	}
	if !res2.CacheHit || res2.Layer.Digest != res1.Layer.Digest {
		t.Fatalf("expected layer cache hit matching %s, got %+v", res1.Layer.Digest, res2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected zero additional HTTPS downloads on build cache hit, got %d", hits.Load())
	}

	// ForceRebuild must still reuse the SHA-256-verified cached archive without re-downloading.
	res3, err := b.Build(ctx, recipe, BuildOptions{ForceRebuild: true})
	if err != nil {
		t.Fatalf("ForceRebuild BuildToolchain failed: %v", err)
	}
	if res3.CacheHit || res3.Layer.Digest != res1.Layer.Digest {
		t.Fatalf("expected deterministic rebuild digest %s, got %+v", res1.Layer.Digest, res3)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected cached tarball reuse on ForceRebuild, got hits=%d", hits.Load())
	}
}

func TestBuildToolchainNegativeSecurityCases(t *testing.T) {
	t.Parallel()

	archiveBytes, archiveSHA := makeTestTarGz(t, map[string]string{
		"demo-1.0/bin/demo": "#!/bin/sh\necho ok\n",
	})

	httpPlain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(archiveBytes)
	}))
	defer httpPlain.Close()

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect-http":
			http.Redirect(w, r, httpPlain.URL+"/downgrade.tar.gz", http.StatusFound)
		default:
			_, _ = w.Write(archiveBytes)
		}
	}))
	defer tlsSrv.Close()

	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		arch = "amd64"
	}

	baseRecipe := func(url, sha string, cmds []string) Recipe {
		return Recipe{
			APIVersion: RecipeAPIVersion,
			Kind:       layers.KindToolchain,
			Name:       "demo",
			Version:    "1.0.0",
			Arch:       arch,
			Toolchain: &ToolchainSpec{
				TargetDir:      "/opt/strata/toolchains/demo",
				ProfileDName:   "strata-demo.sh",
				ProfileDScript: `export PATH="/opt/strata/toolchains/demo/bin${PATH:+:${PATH}}"`,
				Artifacts: []ToolchainArtifact{
					{
						Arch:         arch,
						URL:          url,
						SHA256:       sha,
						SHA256Source: "test-harness",
						Filename:     "demo.tar.gz",
					},
				},
				InstallCommands: cmds,
			},
		}
	}

	ctx := context.Background()

	t.Run("checksum_mismatch", func(t *testing.T) {
		b, _ := newTestToolchainBuilder(t, tlsSrv.Client())
		badSHA := strings.Repeat("0", 64)
		r := baseRecipe(tlsSrv.URL+"/ok.tar.gz", badSHA, []string{"true"})
		_, err := b.Build(ctx, r, BuildOptions{})
		if !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("expected ErrChecksumMismatch, got %v", err)
		}
	})

	t.Run("non_https_url_refused", func(t *testing.T) {
		b, _ := newTestToolchainBuilder(t, tlsSrv.Client())
		r := baseRecipe(httpPlain.URL+"/ok.tar.gz", archiveSHA, []string{"true"})
		if _, err := b.Build(ctx, r, BuildOptions{}); err == nil {
			t.Fatalf("expected non-https URL rejection, got nil")
		}
	})

	t.Run("https_to_http_redirect_refused", func(t *testing.T) {
		b, _ := newTestToolchainBuilder(t, tlsSrv.Client())
		r := baseRecipe(tlsSrv.URL+"/redirect-http", archiveSHA, []string{"true"})
		_, err := b.Build(ctx, r, BuildOptions{})
		if err == nil || !strings.Contains(err.Error(), "insecure redirect") {
			t.Fatalf("expected insecure redirect refusal, got %v", err)
		}
	})

	t.Run("forbids_dpkg_and_etc_environment_writes", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cmd  string
		}{
			{
				name: "dpkg_status",
				cmd:  `mkdir -p "${STRATA_STAGE_ROOT}/var/lib/dpkg" && touch "${STRATA_STAGE_ROOT}/var/lib/dpkg/status"`,
			},
			{
				name: "etc_environment",
				cmd:  `echo FOO=1 >> "${STRATA_STAGE_ROOT}/etc/environment"`,
			},
			{
				name: "usr_local_bin",
				cmd:  `mkdir -p "${STRATA_STAGE_ROOT}/usr/local/bin" && touch "${STRATA_STAGE_ROOT}/usr/local/bin/evil"`,
			},
			{
				name: "escaping_symlink",
				cmd:  `mkdir -p "${STRATA_TARGET_DIR}/bin" && ln -s ../../../../etc/passwd "${STRATA_TARGET_DIR}/bin/escape"`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				b, ls := newTestToolchainBuilder(t, tlsSrv.Client())
				r := baseRecipe(tlsSrv.URL+"/ok.tar.gz", archiveSHA, []string{tc.cmd})
				_, err := b.Build(ctx, r, BuildOptions{})
				if !errors.Is(err, ErrToolchainViolation) {
					t.Fatalf("%s: expected ErrToolchainViolation, got %v", tc.name, err)
				}
				// Verify no unsealed or partial layer was left in layersDir.
				list, lErr := ls.List(ctx)
				if lErr != nil {
					t.Fatal(lErr)
				}
				if len(list) != 0 {
					t.Fatalf("%s: expected zero layers committed after violation, got %d", tc.name, len(list))
				}
			})
		}
	})

	t.Run("forbids_wrong_target_dir_or_profile_name", func(t *testing.T) {
		b, _ := newTestToolchainBuilder(t, tlsSrv.Client())
		badTarget := baseRecipe(tlsSrv.URL+"/ok.tar.gz", archiveSHA, []string{"true"})
		badTarget.Toolchain.TargetDir = "/opt/strata/toolchains/other"
		if _, err := b.Build(ctx, badTarget, BuildOptions{}); !errors.Is(err, ErrToolchainViolation) {
			t.Fatalf("expected ErrToolchainViolation for mismatched target_dir, got %v", err)
		}

		badProfile := baseRecipe(tlsSrv.URL+"/ok.tar.gz", archiveSHA, []string{"true"})
		badProfile.Toolchain.ProfileDName = "strata-other.sh"
		if _, err := b.Build(ctx, badProfile, BuildOptions{}); !errors.Is(err, ErrToolchainViolation) {
			t.Fatalf("expected ErrToolchainViolation for mismatched profile_d_name, got %v", err)
		}
	})

	t.Run("clean_path_traversal_filename_rejected", func(t *testing.T) {
		if _, err := artifactFilename(ToolchainArtifact{Filename: "../evil.tgz"}); err == nil {
			t.Fatalf("expected error for traversal filename")
		}
		if _, err := artifactFilename(ToolchainArtifact{Filename: "sub/file.tgz"}); err == nil {
			t.Fatalf("expected error for slash in filename")
		}
	})

	t.Run("default_http_client_timeout_and_redirect_policy", func(t *testing.T) {
		b, _ := newTestToolchainBuilder(t, nil)
		c := b.toolchainHTTPClient()
		if c.Timeout < 30*time.Minute {
			t.Fatalf("client timeout = %v, want >= 30m", c.Timeout)
		}
		tr, ok := c.Transport.(*http.Transport)
		if !ok || tr.ResponseHeaderTimeout != 30*time.Second {
			t.Fatalf("expected cloned transport with 30s ResponseHeaderTimeout, got %#v", c.Transport)
		}
		if c.CheckRedirect == nil {
			t.Fatal("expected CheckRedirect policy to be set")
		}
	})
}
