package imagebuild

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/jobs"
	"github.com/jklqw/strata/internal/layers"
)

// JobKindImageBuild is the persistent job kind for asynchronous image/layer builds.
const JobKindImageBuild = "image.build"

// BuildImageRequest is the HTTP JSON body accepted by POST /v1/images:build.
type BuildImageRequest struct {
	Recipe       *Recipe `json:"recipe,omitempty"`
	RecipeYAML   string  `json:"recipe_yaml,omitempty"`
	RecipeRef    string  `json:"recipe_ref,omitempty"`
	ForceRebuild bool    `json:"force_rebuild,omitempty"`
	Register     *bool   `json:"register,omitempty"`
}

// BuildJobResponse is returned with HTTP 202 Accepted by POST /v1/images:build.
type BuildJobResponse struct {
	JobID string   `json:"job_id"`
	Job   jobs.Job `json:"job"`
}

// ImageListResponse wraps image manifests returned by GET /v1/images.
type ImageListResponse struct {
	Images []images.Manifest `json:"images"`
}

// LayerListResponse wraps layer metadata returned by GET /v1/layers.
type LayerListResponse struct {
	Layers []layers.Meta `json:"layers"`
}

type buildJobPayload struct {
	Recipe       Recipe `json:"recipe"`
	ForceRebuild bool   `json:"force_rebuild,omitempty"`
	Register     bool   `json:"register"`
}

// HandlerOptions configures image, layer, and build HTTP/job handlers.
type HandlerOptions struct {
	LayerStore *layers.Store
	Registry   *images.Registry
	Builder    *Builder
	Runner     *jobs.Runner
	RecipesDir string
}

// RegisterJobHandlers registers the asynchronous image build worker on runner.
// Must be called before runner.Start so interrupted build jobs recover cleanly.
func RegisterJobHandlers(runner *jobs.Runner, builder *Builder) {
	if runner == nil || builder == nil {
		return
	}
	runner.Register(JobKindImageBuild, func(ctx context.Context, rep jobs.Reporter) (json.RawMessage, error) {
		var payload buildJobPayload
		if err := json.Unmarshal(rep.Job().Payload, &payload); err != nil {
			return nil, fmt.Errorf("decode image build job payload: %w", err)
		}
		res, err := builder.Build(ctx, payload.Recipe, BuildOptions{
			ForceRebuild: payload.ForceRebuild,
			Register:     payload.Register,
			ProgressFn: func(pct int, stage string) {
				_ = rep.Progress(ctx, pct, stage)
			},
		})
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(res)
		if err != nil {
			return nil, fmt.Errorf("marshal image build result: %w", err)
		}
		return raw, nil
	})
}

// RegisterRoutes mounts /v1/images* and /v1/layers* endpoints onto mux.
func RegisterRoutes(mux *http.ServeMux, opts HandlerOptions) {
	h := &handler{
		layerStore: opts.LayerStore,
		registry:   opts.Registry,
		builder:    opts.Builder,
		runner:     opts.Runner,
		recipesDir: strings.TrimSpace(opts.RecipesDir),
	}

	mux.HandleFunc("GET /v1/images", h.listImages)
	mux.HandleFunc("POST /v1/images:build", h.buildImage)
	mux.HandleFunc("POST /v1/images:gc", h.gcImages)
	mux.HandleFunc("GET /v1/images/{ref}", h.inspectImage)
	mux.HandleFunc("DELETE /v1/images/{ref}", h.deleteImage)
	mux.HandleFunc("POST /v1/images/", h.postImageAction)

	mux.HandleFunc("GET /v1/layers", h.listLayers)
	mux.HandleFunc("GET /v1/layers/{digest}", h.inspectLayer)
}

type handler struct {
	layerStore *layers.Store
	registry   *images.Registry
	builder    *Builder
	runner     *jobs.Runner
	recipesDir string
}

func (h *handler) listImages(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "registry_unavailable", "image registry is not configured", nil)
		return
	}
	list, err := h.registry.List(r.Context())
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "image_list_failed", "failed to list images", err.Error())
		return
	}
	if list == nil {
		list = []images.Manifest{}
	}
	api.WriteJSON(w, http.StatusOK, ImageListResponse{Images: list})
}

func (h *handler) inspectImage(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "registry_unavailable", "image registry is not configured", nil)
		return
	}
	ref := strings.TrimSpace(r.PathValue("ref"))
	details, err := h.registry.Inspect(r.Context(), ref)
	if err != nil {
		writeImageRegistryError(w, r, ref, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, details)
}

func (h *handler) deleteImage(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "registry_unavailable", "image registry is not configured", nil)
		return
	}
	ref := strings.TrimSpace(r.PathValue("ref"))
	deleted, err := h.registry.Delete(r.Context(), ref)
	if err != nil {
		writeImageRegistryError(w, r, ref, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, deleted)
}

func (h *handler) postImageAction(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "registry_unavailable", "image registry is not configured", nil)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/images/")
	ref, ok := strings.CutSuffix(rest, ":verify")
	if !ok || strings.Contains(ref, "/") || strings.TrimSpace(ref) == "" {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "unsupported images action path", nil)
		return
	}

	details, err := h.registry.Verify(r.Context(), ref)
	if err != nil {
		writeImageRegistryError(w, r, ref, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, details)
}

func (h *handler) buildImage(w http.ResponseWriter, r *http.Request) {
	if h.builder == nil || h.runner == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "builder_unavailable", "image builder is not configured", nil)
		return
	}

	var req BuildImageRequest
	if !api.DecodeJSON(w, r, &req) {
		return
	}

	recipe, err := h.resolveBuildRecipe(req)
	if err != nil {
		status := http.StatusBadRequest
		code := "invalid_recipe"
		if errors.Is(err, images.ErrNotFound) {
			status = http.StatusNotFound
			code = "recipe_not_found"
		}
		api.WriteError(w, r, status, code, err.Error(), nil)
		return
	}

	register := true
	if req.Register != nil {
		register = *req.Register
	}
	rawPayload, err := json.Marshal(buildJobPayload{
		Recipe:       recipe,
		ForceRebuild: req.ForceRebuild,
		Register:     register,
	})
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "job_encode_failed", "failed to encode image build payload", err.Error())
		return
	}

	job, err := h.runner.Submit(r.Context(), jobs.SubmitRequest{
		Kind:    JobKindImageBuild,
		Payload: rawPayload,
	})
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "job_submit_failed", "failed to queue image build job", err.Error())
		return
	}
	api.WriteJSON(w, http.StatusAccepted, BuildJobResponse{
		JobID: job.ID,
		Job:   job,
	})
}

func (h *handler) resolveBuildRecipe(req BuildImageRequest) (Recipe, error) {
	sources := 0
	if req.Recipe != nil {
		sources++
	}
	if strings.TrimSpace(req.RecipeYAML) != "" {
		sources++
	}
	if strings.TrimSpace(req.RecipeRef) != "" {
		sources++
	}
	if sources != 1 {
		return Recipe{}, errors.New("specify exactly one of recipe, recipe_yaml, or recipe_ref")
	}

	var rec Recipe
	switch {
	case req.Recipe != nil:
		rec = *req.Recipe
		rec.applyDefaults()
		if err := rec.Validate(); err != nil {
			return Recipe{}, err
		}
	case strings.TrimSpace(req.RecipeYAML) != "":
		var err error
		rec, err = ParseRecipe([]byte(req.RecipeYAML))
		if err != nil {
			return Recipe{}, err
		}
	default:
		var err error
		rec, err = h.loadNamedRecipe(strings.TrimSpace(req.RecipeRef))
		if err != nil {
			return Recipe{}, err
		}
	}
	if rec.Kind == layers.KindBase && rec.Base != nil && rec.Base.InstallStrataInit &&
		strings.TrimSpace(h.builder.strataInitBinary) == "" {
		return Recipe{}, errors.New("recipe requires strata-init binary on daemon host")
	}
	return rec, nil
}

func (h *handler) loadNamedRecipe(ref string) (Recipe, error) {
	if err := images.ValidateName(ref); err != nil {
		return Recipe{}, fmt.Errorf("invalid recipe_ref %q: %w", ref, err)
	}
	if h.recipesDir == "" {
		return Recipe{}, fmt.Errorf("%w: no recipes directory configured for %q", images.ErrNotFound, ref)
	}

	root, err := os.OpenRoot(filepath.Clean(h.recipesDir))
	if err != nil {
		return Recipe{}, fmt.Errorf("open recipes directory: %w", err)
	}
	defer func() { _ = root.Close() }()

	candidates := []string{
		filepath.ToSlash(filepath.Join("base", ref+".yaml")),
		filepath.ToSlash(filepath.Join("toolchains", ref+".yaml")),
		ref + ".yaml",
	}
	for _, rel := range candidates {
		raw, err := root.ReadFile(rel)
		if err == nil {
			return ParseRecipe(raw)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return Recipe{}, fmt.Errorf("read recipe %q: %w", rel, err)
		}
	}
	return Recipe{}, fmt.Errorf("%w: recipe %q not found", images.ErrNotFound, ref)
}

func (h *handler) gcImages(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "registry_unavailable", "image registry is not configured", nil)
		return
	}
	res, err := h.registry.GC(r.Context())
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "gc_failed", "failed to garbage-collect unreferenced layers", err.Error())
		return
	}
	if res.DeletedLayers == nil {
		res.DeletedLayers = []string{}
	}
	api.WriteJSON(w, http.StatusOK, res)
}

func (h *handler) listLayers(w http.ResponseWriter, r *http.Request) {
	if h.layerStore == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "layer_store_unavailable", "layer store is not configured", nil)
		return
	}
	list, err := h.layerStore.List(r.Context())
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "layer_list_failed", "failed to list layers", err.Error())
		return
	}
	if list == nil {
		list = []layers.Meta{}
	}
	api.WriteJSON(w, http.StatusOK, LayerListResponse{Layers: list})
}

func (h *handler) inspectLayer(w http.ResponseWriter, r *http.Request) {
	if h.layerStore == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "layer_store_unavailable", "layer store is not configured", nil)
		return
	}
	digest := strings.TrimSpace(r.PathValue("digest"))
	meta, err := h.layerStore.VerifyFast(r.Context(), digest)
	if err != nil {
		writeLayerError(w, r, digest, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, meta)
}

func writeImageRegistryError(w http.ResponseWriter, r *http.Request, ref string, err error) {
	switch {
	case errors.Is(err, images.ErrInvalidRef), errors.Is(err, layers.ErrInvalidDigest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_image_ref", err.Error(), map[string]string{"ref": ref})
	case errors.Is(err, images.ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "image_not_found", err.Error(), map[string]string{"ref": ref})
	case errors.Is(err, images.ErrInUse):
		api.WriteError(w, r, http.StatusConflict, "image_in_use", err.Error(), map[string]string{"ref": ref})
	case errors.Is(err, layers.ErrNotFound):
		api.WriteError(w, r, http.StatusConflict, "missing_layer", err.Error(), map[string]string{"ref": ref})
	case errors.Is(err, layers.ErrTampered), errors.Is(err, layers.ErrUnsealed):
		api.WriteError(w, r, http.StatusConflict, "layer_tampered", err.Error(), map[string]string{"ref": ref})
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "image_error", "image operation failed", err.Error())
	}
}

func writeLayerError(w http.ResponseWriter, r *http.Request, digest string, err error) {
	switch {
	case errors.Is(err, layers.ErrInvalidDigest):
		api.WriteError(w, r, http.StatusBadRequest, "invalid_layer_digest", err.Error(), map[string]string{"digest": digest})
	case errors.Is(err, layers.ErrNotFound):
		api.WriteError(w, r, http.StatusNotFound, "layer_not_found", err.Error(), map[string]string{"digest": digest})
	case errors.Is(err, layers.ErrTampered), errors.Is(err, layers.ErrUnsealed):
		api.WriteError(w, r, http.StatusConflict, "layer_tampered", err.Error(), map[string]string{"digest": digest})
	case errors.Is(err, layers.ErrInUse):
		api.WriteError(w, r, http.StatusConflict, "layer_in_use", err.Error(), map[string]string{"digest": digest})
	default:
		api.WriteError(w, r, http.StatusInternalServerError, "layer_error", "layer operation failed", err.Error())
	}
}
