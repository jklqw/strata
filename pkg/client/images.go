package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// LayerPackage records one installed package entry inside a layer SBOM.
type LayerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
}

// LayerSBOM captures software inventory metadata stored with a sealed layer.
type LayerSBOM struct {
	Format   string         `json:"format,omitempty"`
	Packages []LayerPackage `json:"packages,omitempty"`
}

// LayerMeta matches GET /v1/layers and GET /v1/layers/{digest} payloads.
type LayerMeta struct {
	Digest       string            `json:"digest"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Kind         string            `json:"kind"`
	SizeBytes    int64             `json:"size_bytes"`
	FileCount    int64             `json:"file_count"`
	ParentDigest string            `json:"parent_digest,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	SBOM         LayerSBOM         `json:"sbom,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// ImageManifest matches registered image records returned by GET /v1/images and DELETE /v1/images/{ref}.
type ImageManifest struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	BaseDigest string            `json:"base_digest"`
	Layers     []string          `json:"layers"`
	Labels     map[string]string `json:"labels,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
}

// ImageDetails matches GET /v1/images/{ref} and POST /v1/images/{ref}:verify payloads.
type ImageDetails struct {
	Manifest   ImageManifest     `json:"manifest"`
	Layers     []LayerMeta       `json:"layers"`
	Toolchains []string          `json:"toolchains,omitempty"`
	TotalBytes int64             `json:"total_bytes"`
	Packages   []LayerPackage    `json:"packages,omitempty"`
	Verified   bool              `json:"verified"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// GCResult matches POST /v1/images:gc output.
type GCResult struct {
	DeletedLayers []string `json:"deleted_layers"`
}

// BaseSpec configures an mmdebstrap-built Ubuntu rootfs layer in BuildImageRequest.
type BaseSpec struct {
	Suite               string   `json:"suite"`
	Variant             string   `json:"variant,omitempty"`
	Mirror              string   `json:"mirror"`
	Components          []string `json:"components,omitempty"`
	Packages            []string `json:"packages"`
	Locale              string   `json:"locale,omitempty"`
	StripCaps           []string `json:"strip_caps,omitempty"`
	InstallStrataInit   bool     `json:"install_strata_init,omitempty"`
	StrataInitContainer string   `json:"strata_init_container_path,omitempty"`
	CustomizeCommands   []string `json:"customize_commands,omitempty"`
}

// ToolchainArtifact describes a SHA-256 pinned upstream archive in Recipe.
type ToolchainArtifact struct {
	Arch         string `json:"arch"`
	URL          string `json:"url"`
	SHA256       string `json:"sha256"`
	SHA256Source string `json:"sha256_source"`
	Filename     string `json:"filename,omitempty"`
}

// ToolchainSpec configures a composable non-apt toolchain layer in Recipe.
type ToolchainSpec struct {
	TargetDir       string              `json:"target_dir"`
	ProfileDName    string              `json:"profile_d_name"`
	ProfileDScript  string              `json:"profile_d_script"`
	EnvAppend       map[string]string   `json:"env_append,omitempty"`
	Artifacts       []ToolchainArtifact `json:"artifacts"`
	InstallCommands []string            `json:"install_commands"`
	SmokeCommand    string              `json:"smoke_command,omitempty"`
}

// ImageRecipe mirrors strata.image/v1 build specifications sent to POST /v1/images:build.
type ImageRecipe struct {
	APIVersion string            `json:"api_version"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	Arch       string            `json:"arch,omitempty"`
	ImageName  string            `json:"image_name,omitempty"`
	Base       *BaseSpec         `json:"base,omitempty"`
	Toolchain  *ToolchainSpec    `json:"toolchain,omitempty"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// BuildImageRequest parameterizes POST /v1/images:build.
type BuildImageRequest struct {
	Recipe       *ImageRecipe `json:"recipe,omitempty"`
	RecipeYAML   string       `json:"recipe_yaml,omitempty"`
	RecipeRef    string       `json:"recipe_ref,omitempty"`
	ForceRebuild bool         `json:"force_rebuild,omitempty"`
	Register     *bool        `json:"register,omitempty"`
}

// BuildJobResponse is returned by POST /v1/images:build (HTTP 202).
type BuildJobResponse struct {
	JobID string `json:"job_id"`
	Job   Job    `json:"job"`
}

// ImageBuildResult mirrors the JSON object stored in completed image.build job results.
type ImageBuildResult struct {
	Layer    LayerMeta      `json:"layer"`
	Image    *ImageManifest `json:"image,omitempty"`
	CacheHit bool           `json:"cache_hit"`
	CacheKey string         `json:"cache_key"`
	Resumed  bool           `json:"resumed"`
}

// ListImages queries GET /v1/images.
func (c *Client) ListImages(ctx context.Context) ([]ImageManifest, error) {
	var resp struct {
		Images []ImageManifest `json:"images"`
	}
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/images", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Images, nil
}

// InspectImage queries GET /v1/images/{ref}.
func (c *Client) InspectImage(ctx context.Context, ref string) (*ImageDetails, error) {
	var out ImageDetails
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/images/"+url.PathEscape(ref), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VerifyImage invokes POST /v1/images/{ref}:verify for full SHA-256 verification.
func (c *Client) VerifyImage(ctx context.Context, ref string) (*ImageDetails, error) {
	var out ImageDetails
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/images/"+url.PathEscape(ref)+":verify", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// BuildImage queues an asynchronous image build via POST /v1/images:build.
func (c *Client) BuildImage(ctx context.Context, req BuildImageRequest) (*BuildJobResponse, error) {
	var out BuildJobResponse
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/images:build", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteImage removes a registered image manifest via DELETE /v1/images/{ref}.
func (c *Client) DeleteImage(ctx context.Context, ref string) (*ImageManifest, error) {
	var out ImageManifest
	if err := c.DoJSON(ctx, http.MethodDelete, "/v1/images/"+url.PathEscape(ref), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GCImages garbage-collects unreferenced sealed layers via POST /v1/images:gc.
func (c *Client) GCImages(ctx context.Context) (*GCResult, error) {
	var out GCResult
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/images:gc", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListLayers queries GET /v1/layers.
func (c *Client) ListLayers(ctx context.Context) ([]LayerMeta, error) {
	var resp struct {
		Layers []LayerMeta `json:"layers"`
	}
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/layers", nil, &resp); err != nil {
		return nil, err
	}
	return resp.Layers, nil
}

// InspectLayer queries GET /v1/layers/{digest}.
func (c *Client) InspectLayer(ctx context.Context, digest string) (*LayerMeta, error) {
	var out LayerMeta
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/layers/"+url.PathEscape(digest), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WaitJob polls GET /v1/jobs/{id} until the job reaches a terminal state (completed, failed, or canceled).
func (c *Client) WaitJob(ctx context.Context, id string, pollInterval time.Duration, onProgress func(Job)) (*Job, error) {
	if strings.TrimSpace(id) == "" {
		return nil, errors.New("job id must not be empty")
	}
	if pollInterval <= 0 {
		pollInterval = 250 * time.Millisecond
	}

	lastPct := -1
	lastMsg := ""
	lastStatus := ""

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		job, err := c.GetJob(ctx, id)
		if err != nil {
			return nil, err
		}
		if onProgress != nil && (job.Status != lastStatus || job.ProgressPct != lastPct || job.ProgressMsg != lastMsg) {
			onProgress(*job)
			lastStatus = job.Status
			lastPct = job.ProgressPct
			lastMsg = job.ProgressMsg
		}
		switch job.Status {
		case "completed":
			return job, nil
		case "failed":
			msg := strings.TrimSpace(job.ErrorMsg)
			if msg == "" {
				msg = "job failed"
			}
			return job, fmt.Errorf("job %s failed: %s", job.ID, msg)
		case "canceled":
			msg := strings.TrimSpace(job.ErrorMsg)
			if msg == "" {
				msg = "job canceled"
			}
			return job, fmt.Errorf("job %s canceled: %s", job.ID, msg)
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
