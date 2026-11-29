package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jklqw/strata/pkg/client"
)

func TestCLIImageCommandsAgainstFakeServer(t *testing.T) {
	digest := strings.Repeat("a", 64)
	now := time.Date(2026, 11, 30, 2, 0, 0, 0, time.UTC)

	manifest := client.ImageManifest{
		ID:         "img_1234",
		Name:       "ubuntu-24.04",
		Version:    "1.0.0",
		BaseDigest: digest,
		Layers:     []string{digest},
		CreatedAt:  now,
	}
	layerMeta := client.LayerMeta{
		Digest:    digest,
		Name:      "ubuntu-24.04",
		Version:   "1.0.0",
		Kind:      "base",
		SizeBytes: 153 * 1024 * 1024,
		FileCount: 8328,
		SBOM: client.LayerSBOM{
			Format: "dpkg",
			Packages: []client.LayerPackage{
				{Name: "bash", Version: "5.2.21-2ubuntu4", Arch: "amd64"},
				{Name: "curl", Version: "8.5.0-2ubuntu10", Arch: "amd64"},
			},
		},
		CreatedAt: now,
	}
	details := client.ImageDetails{
		Manifest:   manifest,
		Layers:     []client.LayerMeta{layerMeta},
		TotalBytes: layerMeta.SizeBytes,
		Packages:   layerMeta.SBOM.Packages,
		Verified:   true,
	}
	buildResultRaw, _ := json.Marshal(client.ImageBuildResult{
		Layer:    layerMeta,
		Image:    &manifest,
		CacheHit: false,
	})

	pollCount := 0
	var gotBuildYAML string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/images", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"images": []client.ImageManifest{manifest}})
	})
	mux.HandleFunc("POST /v1/images:build", func(w http.ResponseWriter, r *http.Request) {
		var req client.BuildImageRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotBuildYAML = req.RecipeYAML
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(client.BuildJobResponse{
			JobID: "job_build_1",
			Job: client.Job{
				ID:        "job_build_1",
				Kind:      "image.build",
				Status:    "queued",
				CreatedAt: now,
				UpdatedAt: now,
			},
		})
	})
	mux.HandleFunc("GET /v1/jobs/job_build_1", func(w http.ResponseWriter, _ *http.Request) {
		pollCount++
		status := "running"
		pct := 50
		msg := "running mmdebstrap"
		var res json.RawMessage
		if pollCount >= 2 {
			status = "completed"
			pct = 100
			msg = "complete"
			res = buildResultRaw
		}
		_ = json.NewEncoder(w).Encode(client.Job{
			ID:          "job_build_1",
			Kind:        "image.build",
			Status:      status,
			ProgressPct: pct,
			ProgressMsg: msg,
			Result:      res,
			CreatedAt:   now,
			UpdatedAt:   now,
		})
	})
	mux.HandleFunc("GET /v1/images/ubuntu-24.04@1.0.0", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(details)
	})
	mux.HandleFunc("POST /v1/images/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "tampered:verify") {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(client.APIError{
				Code:    "layer_tampered",
				Message: "layer integrity verification failed",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(details)
	})
	mux.HandleFunc("DELETE /v1/images/ubuntu-24.04@1.0.0", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(manifest)
	})
	mux.HandleFunc("POST /v1/images:gc", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(client.GCResult{DeletedLayers: []string{digest}})
	})
	mux.HandleFunc("GET /v1/layers", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"layers": []client.LayerMeta{layerMeta}})
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	t.Run("image ls table and json", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := Run(t.Context(), []string{"image", "ls", "--host", ts.URL}, &out, &errBuf); code != ExitOK {
			t.Fatalf("ls code=%d stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "ubuntu-24.04") || !strings.Contains(out.String(), "1.0.0") {
			t.Fatalf("unexpected ls output:\n%s", out.String())
		}
		out.Reset()
		if code := Run(t.Context(), []string{"--host", ts.URL, "-o", "json", "image", "ls"}, &out, &errBuf); code != ExitOK {
			t.Fatalf("ls json code=%d stderr=%s", code, errBuf.String())
		}
		var imgs []client.ImageManifest
		if err := json.Unmarshal(out.Bytes(), &imgs); err != nil || len(imgs) != 1 {
			t.Fatalf("unexpected ls json: err=%v out=%s", err, out.String())
		}
	})

	t.Run("image inspect with sbom and verify", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := Run(t.Context(), []string{"image", "inspect", "--host", ts.URL, "--sbom", "ubuntu-24.04@1.0.0"}, &out, &errBuf); code != ExitOK {
			t.Fatalf("inspect code=%d stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "SBOM Packages: 2") || !strings.Contains(out.String(), "bash") {
			t.Fatalf("expected SBOM packages in inspect output:\n%s", out.String())
		}

		out.Reset()
		if code := Run(t.Context(), []string{"image", "verify", "--host", ts.URL, "ubuntu-24.04@1.0.0"}, &out, &errBuf); code != ExitOK {
			t.Fatalf("verify code=%d stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(out.String(), "Verified:      true (full_sha256=true)") {
			t.Fatalf("unexpected verify output:\n%s", out.String())
		}

		out.Reset()
		errBuf.Reset()
		if code := Run(t.Context(), []string{"image", "verify", "--host", ts.URL, "tampered"}, &out, &errBuf); code != ExitErr {
			t.Fatalf("tampered verify exit=%d, want ExitErr (stderr=%s)", code, errBuf.String())
		}
	})

	t.Run("image build with recipe file", func(t *testing.T) {
		recipeFile := filepath.Join(t.TempDir(), "test.yaml")
		if err := os.WriteFile(recipeFile, []byte("api_version: strata.image/v1\nkind: base\nname: ubuntu-24.04\nversion: 1.0.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		var out, errBuf bytes.Buffer
		code := Run(t.Context(), []string{"image", "build", "--host", ts.URL, "--recipe", recipeFile}, &out, &errBuf)
		if code != ExitOK {
			t.Fatalf("build code=%d stderr=%s", code, errBuf.String())
		}
		if !strings.Contains(gotBuildYAML, "ubuntu-24.04") {
			t.Fatalf("expected server to receive recipe YAML, got %q", gotBuildYAML)
		}
		if !strings.Contains(out.String(), "SBOM Count:   2 packages") {
			t.Fatalf("expected SBOM summary in build output:\n%s", out.String())
		}
	})

	t.Run("image layers rm and gc", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		if code := Run(t.Context(), []string{"image", "layers", "--host", ts.URL}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "8328") {
			t.Fatalf("layers code=%d out=%s stderr=%s", code, out.String(), errBuf.String())
		}
		out.Reset()
		if code := Run(t.Context(), []string{"image", "rm", "--host", ts.URL, "ubuntu-24.04@1.0.0"}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "Deleted image") {
			t.Fatalf("rm code=%d out=%s stderr=%s", code, out.String(), errBuf.String())
		}
		out.Reset()
		if code := Run(t.Context(), []string{"image", "gc", "--host", ts.URL}, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), digest) {
			t.Fatalf("gc code=%d out=%s stderr=%s", code, out.String(), errBuf.String())
		}
	})
}
