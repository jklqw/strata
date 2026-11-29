package imagebuild

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/pkg/client"
)

func setupImageBuildAPITest(t *testing.T, withMockRootfs bool) (*api.Server, *layers.Store, *images.Registry, *jobs.Runner, string) {
	t.Helper()
	ctx := t.Context()
	tmp := t.TempDir()
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", tmp).Run()
	})

	db, err := store.Open(ctx, filepath.Join(tmp, "strata.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	reqRoot := false
	ls, err := layers.NewStore(layers.Options{
		LayersDir:        filepath.Join(tmp, "layers"),
		TmpDir:           filepath.Join(tmp, "tmp"),
		DB:               db,
		RequireRootOwner: &reqRoot,
	})
	if err != nil {
		t.Fatalf("layers.NewStore: %v", err)
	}
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(tmp, "images"),
		LayerStore: ls,
		DB:         db,
	})
	if err != nil {
		t.Fatalf("images.NewRegistry: %v", err)
	}

	var runnerCmd CommandRunner
	if withMockRootfs {
		runnerCmd = &mockRunner{
			fn: func(_ context.Context, name string, _ []string, args ...string) ([]byte, error) {
				if name != "mmdebstrap" {
					return nil, nil
				}
				diffDir := args[len(args)-2]
				return nil, seedMinimalFakeRootfs(diffDir)
			},
		}
	}

	b, err := NewBuilder(BuilderOptions{
		LayerStore:   ls,
		Registry:     reg,
		CacheDir:     filepath.Join(tmp, "cache"),
		TmpDir:       filepath.Join(tmp, "tmp"),
		Runner:       runnerCmd,
		isRootFn:     func() bool { return true },
		mountBindFn:  func(_, _ string) error { return nil },
		unmountFn:    func(_ string) error { return nil },
		isMountedFn:  func(_ string) (bool, error) { return false, nil },
		syncFn:       func() {},
		verifyCapFn:  func(_ string) (bool, error) { return false, nil },
		requireLinux: false,
	})
	if err != nil {
		t.Fatalf("NewBuilder: %v", err)
	}

	bus := events.NewBus(db, 128)
	jr, err := jobs.NewRunner(jobs.RunnerOptions{
		Store:   db,
		Bus:     bus,
		Workers: 2,
	})
	if err != nil {
		t.Fatalf("jobs.NewRunner: %v", err)
	}
	RegisterJobHandlers(jr, b)
	if err := jr.Start(ctx); err != nil {
		t.Fatalf("jobs.Start: %v", err)
	}
	t.Cleanup(jr.Close)

	recipesDir := filepath.Join(tmp, "recipes")
	if err := os.MkdirAll(filepath.Join(recipesDir, "base"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.DataDir = tmp
	cfg.Listen.Unix = ""
	cfg.Listen.TCP = ""

	srv, err := api.NewServer(api.ServerOptions{
		Config:     cfg,
		ReadyCheck: db.Ping,
	})
	if err != nil {
		t.Fatalf("api.NewServer: %v", err)
	}
	srv.RegisterRoutes(func(mux *http.ServeMux) {
		jobs.RegisterRoutes(mux, jr)
		RegisterRoutes(mux, HandlerOptions{
			LayerStore: ls,
			Registry:   reg,
			Builder:    b,
			Runner:     jr,
			RecipesDir: recipesDir,
		})
	})

	return srv, ls, reg, jr, recipesDir
}

func seedMinimalFakeRootfs(diffDir string) error {
	for _, rel := range []string{
		"var/lib/dpkg",
		"etc/dpkg/dpkg.cfg.d",
		"etc/apt/apt.conf.d",
		"usr/bin",
		"bin",
	} {
		if err := os.MkdirAll(filepath.Join(diffDir, rel), 0o755); err != nil {
			return err
		}
	}
	dpkgStatus := `Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.21-2ubuntu4

Package: coreutils
Status: install ok installed
Architecture: amd64
Version: 9.4-3ubuntu6
`
	if err := os.WriteFile(filepath.Join(diffDir, "var/lib/dpkg/status"), []byte(dpkgStatus), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(diffDir, "etc/dpkg/dpkg.cfg.d/99mmdebstrap"), []byte("force-unsafe-io\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(diffDir, "usr/bin/ping"), []byte("ping-bin"), 0o755); err != nil {
		return err
	}
	return nil
}

func newTestAPIClient(t *testing.T, srv *api.Server) *client.Client {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Attach a trusted peer identity so auth middleware accepts the httptest transport.
		ctx := api.WithPeerIdentity(r.Context(), &api.PeerIdentity{
			Transport: "unix",
			HasUnixID: true,
			UID:       0,
			GID:       0,
		})
		srv.Handler().ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(ts.Close)

	cl, err := client.New(client.Options{Host: ts.URL})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return cl
}

func TestImageBuildInspectVerifySBOMAndTamperAPI(t *testing.T) {
	srv, ls, _, _, recipesDir := setupImageBuildAPITest(t, true)
	cl := newTestAPIClient(t, srv)

	// Negative cases: empty body, both recipe+recipe_ref, path traversal recipe_ref, invalid recipe.
	t.Run("negative build requests rejected", func(t *testing.T) {
		var tmpAny map[string]any
		if err := cl.DoJSON(t.Context(), http.MethodPost, "/v1/images:build", map[string]any{}, &tmpAny); err == nil {
			t.Fatal("expected 400 for empty build request")
		}
		if err := cl.DoJSON(t.Context(), http.MethodPost, "/v1/images:build", map[string]any{
			"recipe_ref": "../escape",
		}, &tmpAny); err == nil {
			t.Fatal("expected 400 for path traversal recipe_ref")
		}
		if err := cl.DoJSON(t.Context(), http.MethodPost, "/v1/images:build", map[string]any{
			"recipe_yaml": "api_version: wrong/v0\nkind: base\nname: bad\nversion: 1.0.0\n",
		}, &tmpAny); err == nil {
			t.Fatal("expected 400 for bad recipe_yaml")
		}
	})

	recipeYAML := `api_version: strata.image/v1
kind: base
name: ubuntu-test
version: 1.0.0
arch: amd64
base:
  suite: noble
  mirror: http://archive.ubuntu.com/ubuntu
  packages: [ca-certificates]
  strip_caps: [/usr/bin/ping]
`
	if err := os.WriteFile(filepath.Join(recipesDir, "base", "ubuntu-test.yaml"), []byte(recipeYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	buildResp, err := cl.BuildImage(t.Context(), client.BuildImageRequest{
		RecipeRef: "ubuntu-test",
	})
	if err != nil {
		t.Fatalf("BuildImage: %v", err)
	}
	if buildResp.JobID == "" {
		t.Fatal("expected non-empty job_id from BuildImage")
	}

	job, err := cl.WaitJob(t.Context(), buildResp.JobID, 10*time.Millisecond, nil)
	if err != nil {
		t.Fatalf("WaitJob: %v", err)
	}
	var buildResult client.ImageBuildResult
	if err := json.Unmarshal(job.Result, &buildResult); err != nil {
		t.Fatalf("decode build result: %v", err)
	}
	if buildResult.Layer.Digest == "" || buildResult.Image == nil {
		t.Fatalf("expected layer digest and registered image, got %+v", buildResult)
	}

	// List images & layers.
	imgs, err := cl.ListImages(t.Context())
	if err != nil {
		t.Fatalf("ListImages: %v", err)
	}
	if len(imgs) != 1 || imgs[0].Name != "ubuntu-test" {
		t.Fatalf("unexpected images list: %+v", imgs)
	}
	layerList, err := cl.ListLayers(t.Context())
	if err != nil {
		t.Fatalf("ListLayers: %v", err)
	}
	if len(layerList) != 1 || layerList[0].Digest != buildResult.Layer.Digest {
		t.Fatalf("unexpected layers list: %+v", layerList)
	}

	// Inspect & verify must include dpkg SBOM.
	details, err := cl.InspectImage(t.Context(), "ubuntu-test@1.0.0")
	if err != nil {
		t.Fatalf("InspectImage: %v", err)
	}
	if !details.Verified || len(details.Packages) != 2 || details.Packages[0].Name != "bash" {
		t.Fatalf("expected verified image with 2 SBOM packages, got verified=%t pkgs=%+v", details.Verified, details.Packages)
	}

	verified, err := cl.VerifyImage(t.Context(), "ubuntu-test")
	if err != nil {
		t.Fatalf("VerifyImage: %v", err)
	}
	if !verified.Verified || len(verified.Packages) != 2 {
		t.Fatalf("unexpected VerifyImage result: %+v", verified)
	}

	// Tamper a sealed file inside layer diff -> VerifyImage and InspectLayer MUST fail with 409 conflict.
	diffDir, err := ls.DiffDir(buildResult.Layer.Digest)
	if err != nil {
		t.Fatal(err)
	}
	pingPath := filepath.Join(diffDir, "usr/bin/ping")
	_ = os.Chmod(filepath.Dir(pingPath), 0o755)
	_ = os.Chmod(pingPath, 0o644)
	if err := os.WriteFile(pingPath, []byte("TAMPERED"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(pingPath, 0o444)

	if _, err := cl.VerifyImage(t.Context(), "ubuntu-test@1.0.0"); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 tampered error from VerifyImage, got %v", err)
	}
	if _, err := cl.InspectLayer(t.Context(), buildResult.Layer.Digest); err == nil || !strings.Contains(err.Error(), "409") {
		t.Fatalf("expected 409 tampered error from InspectLayer, got %v", err)
	}

	// Delete image and GC unreferenced layer.
	deleted, err := cl.DeleteImage(t.Context(), "ubuntu-test@1.0.0")
	if err != nil {
		t.Fatalf("DeleteImage: %v", err)
	}
	if deleted.Name != "ubuntu-test" {
		t.Fatalf("unexpected deleted manifest: %+v", deleted)
	}
	gcRes, err := cl.GCImages(t.Context())
	if err != nil {
		t.Fatalf("GCImages: %v", err)
	}
	if len(gcRes.DeletedLayers) != 1 || gcRes.DeletedLayers[0] != buildResult.Layer.Digest {
		t.Fatalf("expected 1 GC deleted layer, got %+v", gcRes)
	}
}
