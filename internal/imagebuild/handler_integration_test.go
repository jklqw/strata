//go:build integration

package imagebuild_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/imagebuild"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/store"
	"github.com/jklqw/strata/internal/testharness"
	"github.com/jklqw/strata/pkg/client"
)

func TestImageCLIAndAPIWithSBOMLiveVM(t *testing.T) {
	h := testharness.Require(t)

	dataRoot := os.Getenv("STRATA_DATA_DIR")
	if dataRoot == "" {
		dataRoot = "/var/lib/strata"
	}
	workRoot, err := os.MkdirTemp(dataRoot, "strata-s024-itest-*")
	if err != nil {
		t.Fatalf("mkdtemp under %s: %v", dataRoot, err)
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "chmod", "-R", "u+rwX", workRoot).Run()
		_ = os.RemoveAll(workRoot)
	})

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()

	// Compile the strata CLI binary to test CLI image commands end-to-end against the Unix socket API.
	cliBin := filepath.Join(workRoot, "strata")
	buildCLI := exec.CommandContext(ctx, "go", "build", "-o", cliBin, "../../cmd/strata")
	if out, err := buildCLI.CombinedOutput(); err != nil {
		t.Fatalf("build strata CLI: %v\n%s", err, out)
	}

	db, err := store.Open(ctx, filepath.Join(workRoot, "strata.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ls, err := layers.NewStore(layers.Options{
		LayersDir: filepath.Join(workRoot, "layers"),
		TmpDir:    filepath.Join(workRoot, "tmp"),
		DB:        db,
	})
	if err != nil {
		t.Fatalf("layers.NewStore: %v", err)
	}
	reg, err := images.NewRegistry(images.Options{
		ImagesDir:  filepath.Join(workRoot, "images"),
		LayerStore: ls,
		DB:         db,
	})
	if err != nil {
		t.Fatalf("images.NewRegistry: %v", err)
	}
	b, err := imagebuild.NewBuilder(imagebuild.BuilderOptions{
		LayerStore: ls,
		Registry:   reg,
		CacheDir:   filepath.Join(dataRoot, "cache", "itest-build"),
		TmpDir:     filepath.Join(workRoot, "tmp"),
	})
	if err != nil {
		t.Fatalf("imagebuild.NewBuilder: %v", err)
	}

	bus := events.NewBus(db, 256)
	jr, err := jobs.NewRunner(jobs.RunnerOptions{
		Store:   db,
		Bus:     bus,
		Workers: 2,
	})
	if err != nil {
		t.Fatalf("jobs.NewRunner: %v", err)
	}
	imagebuild.RegisterJobHandlers(jr, b)
	if err := jr.Start(ctx); err != nil {
		t.Fatalf("jobs.Start: %v", err)
	}
	t.Cleanup(jr.Close)

	sockPath := filepath.Join(workRoot, "strata.sock")
	cfg := config.Default()
	cfg.DataDir = workRoot
	cfg.Listen.Unix = sockPath
	cfg.Listen.UnixGroup = ""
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
		imagebuild.RegisterRoutes(mux, imagebuild.HandlerOptions{
			LayerStore: ls,
			Registry:   reg,
			Builder:    b,
			Runner:     jr,
		})
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("api.Start: %v", err)
	}
	t.Cleanup(func() {
		shCtx, cancelSh := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancelSh()
		_ = srv.Shutdown(shCtx)
	})

	recipePath := filepath.Join(workRoot, "smoke.yaml")
	recipeContent := `api_version: strata.image/v1
kind: base
name: ubuntu-cli-smoke
version: 1.0.0
arch: ` + runtime.GOARCH + `
base:
  suite: noble
  variant: minbase
  mirror: http://archive.ubuntu.com/ubuntu
  components: [main]
  packages: [iputils-ping, ca-certificates]
  strip_caps: [/usr/bin/ping]
`
	if err := os.WriteFile(recipePath, []byte(recipeContent), 0o644); err != nil {
		t.Fatal(err)
	}

	hostFlag := "--host=unix://" + sockPath

	runCLI := func(args ...string) ([]byte, error) {
		full := append([]string{hostFlag}, args...)
		cmd := exec.CommandContext(ctx, cliBin, full...)
		return cmd.CombinedOutput()
	}

	// 1. Build via strata image build -o json --recipe ...
	out, err := runCLI("-o", "json", "image", "build", "--force", "--recipe", recipePath)
	if err != nil {
		t.Fatalf("strata image build failed: %v\n%s", err, out)
	}
	var buildOut struct {
		JobID  string                  `json:"job_id"`
		Result client.ImageBuildResult `json:"result"`
	}
	if err := json.Unmarshal(out, &buildOut); err != nil {
		t.Fatalf("decode build JSON: %v\n%s", err, out)
	}
	if buildOut.Result.Layer.Digest == "" || len(buildOut.Result.Layer.SBOM.Packages) == 0 {
		t.Fatalf("expected non-empty digest and SBOM packages, got %+v", buildOut)
	}

	// 2. strata image ls
	out, err = runCLI("image", "ls")
	if err != nil || !strings.Contains(string(out), "ubuntu-cli-smoke") {
		t.Fatalf("strata image ls failed: err=%v out=%s", err, out)
	}

	// 3. strata image inspect --sbom
	out, err = runCLI("image", "inspect", "--sbom", "ubuntu-cli-smoke@1.0.0")
	if err != nil || !strings.Contains(string(out), "SBOM Packages:") || !strings.Contains(string(out), "bash") {
		t.Fatalf("strata image inspect --sbom failed: err=%v out=%s", err, out)
	}

	// 4. strata image verify
	out, err = runCLI("image", "verify", "ubuntu-cli-smoke@1.0.0")
	if err != nil || !strings.Contains(string(out), "Verified:      true (full_sha256=true)") {
		t.Fatalf("strata image verify failed: err=%v out=%s", err, out)
	}

	// 5. Tamper sealed file -> verify MUST reject non-zero!
	diffDir, err := ls.DiffDir(buildOut.Result.Layer.Digest)
	if err != nil {
		t.Fatal(err)
	}
	targetFile := filepath.Join(diffDir, "etc/default/locale")
	_ = os.Chmod(filepath.Dir(targetFile), 0o755)
	_ = os.Chmod(targetFile, 0o644)
	if err := os.WriteFile(targetFile, []byte("LANG=tampered\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := runCLI("image", "verify", "ubuntu-cli-smoke@1.0.0"); err == nil {
		t.Fatalf("expected strata image verify to fail after tampering, got ok:\n%s", out)
	}

	// 6. strata image rm + strata image gc
	if out, err := runCLI("image", "rm", "ubuntu-cli-smoke@1.0.0"); err != nil {
		t.Fatalf("strata image rm failed: %v\n%s", err, out)
	}
	if out, err := runCLI("image", "gc"); err != nil || !strings.Contains(string(out), buildOut.Result.Layer.Digest) {
		t.Fatalf("strata image gc failed: err=%v out=%s", err, out)
	}

	h.AssertClean(t)
}
