package images

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/store"
)

// Options configures an image Registry.
type Options struct {
	ImagesDir  string
	LayerStore *layers.Store
	DB         *store.Store
	Verifier   *layers.MountVerifier
}

// GCResult summarizes layers removed during explicit image garbage collection.
type GCResult struct {
	DeletedLayers []string `json:"deleted_layers"`
}

// Registry manages image manifests on disk and in SQLite backed by an immutable layers.Store.
type Registry struct {
	imagesDir  string
	layerStore *layers.Store
	db         *store.Store
	verifier   *layers.MountVerifier
}

// NewRegistry initializes an image Registry under opts.ImagesDir.
func NewRegistry(opts Options) (*Registry, error) {
	imagesDir := strings.TrimSpace(opts.ImagesDir)
	if imagesDir == "" {
		return nil, errors.New("images directory must not be empty")
	}
	if opts.LayerStore == nil {
		return nil, errors.New("image registry requires non-nil layer store")
	}
	imagesDir = filepath.Clean(imagesDir)
	if err := os.MkdirAll(imagesDir, 0o755); err != nil { // #nosec G301 -- traverses images/<name>/<version>.json
		return nil, fmt.Errorf("create images directory %q: %w", imagesDir, err)
	}
	verifier := opts.Verifier
	if verifier == nil {
		verifier = layers.NewMountVerifier(opts.LayerStore, nil)
	}
	return &Registry{
		imagesDir:  imagesDir,
		layerStore: opts.LayerStore,
		db:         opts.DB,
		verifier:   verifier,
	}, nil
}

// Verifier returns the MountVerifier used for pre-mount layer integrity checks.
func (r *Registry) Verifier() *layers.MountVerifier {
	return r.verifier
}

// Register validates and persists an ordered [base, toolchains...] image manifest.
func (r *Registry) Register(ctx context.Context, in RegisterInput) (Manifest, error) {
	if err := ValidateName(in.Name); err != nil {
		return Manifest{}, err
	}
	if _, err := ParseSemver(in.Version); err != nil {
		return Manifest{}, err
	}
	if len(in.LayerDigests) == 0 {
		return Manifest{}, fmt.Errorf("%w: at least one base layer digest is required", ErrInvalidLayers)
	}
	if len(in.LayerDigests) > MaxLayers {
		return Manifest{}, fmt.Errorf("%w: %d layers exceeds max %d", ErrTooManyLayers, len(in.LayerDigests), MaxLayers)
	}

	seen := make(map[string]struct{}, len(in.LayerDigests))
	for i, d := range in.LayerDigests {
		if err := layers.ValidateDigest(d); err != nil {
			return Manifest{}, fmt.Errorf("%w: layer[%d]: %w", ErrInvalidLayers, i, err)
		}
		if _, dup := seen[d]; dup {
			return Manifest{}, fmt.Errorf("%w: duplicate layer digest %s", ErrInvalidLayers, d)
		}
		seen[d] = struct{}{}

		meta, err := r.layerStore.VerifyFast(ctx, d)
		if err != nil {
			return Manifest{}, fmt.Errorf("%w: layer[%d] (%s): %w", ErrInvalidLayers, i, d, err)
		}
		if i == 0 && meta.Kind != layers.KindBase {
			return Manifest{}, fmt.Errorf("%w: layer[0] (%s) must have kind %q, got %q", ErrInvalidLayers, d, layers.KindBase, meta.Kind)
		}
		if i > 0 && meta.Kind != layers.KindToolchain {
			return Manifest{}, fmt.Errorf("%w: layer[%d] (%s) must have kind %q, got %q", ErrInvalidLayers, i, d, layers.KindToolchain, meta.Kind)
		}
	}

	if existing, err := r.Resolve(ctx, in.Name+"@"+in.Version); err == nil {
		if slices.Equal(existing.Layers, in.LayerDigests) && maps.Equal(nonNilLabels(existing.Labels), nonNilLabels(in.Labels)) {
			return existing, nil
		}
		if !in.Overwrite {
			return Manifest{}, fmt.Errorf("%w: %s@%s", ErrAlreadyExists, in.Name, in.Version)
		}
	} else if !errors.Is(err, ErrNotFound) {
		return Manifest{}, err
	}

	id, err := newImageID()
	if err != nil {
		return Manifest{}, fmt.Errorf("generate image id: %w", err)
	}

	m := Manifest{
		ID:         id,
		Name:       in.Name,
		Version:    in.Version,
		BaseDigest: in.LayerDigests[0],
		Layers:     append([]string(nil), in.LayerDigests...),
		Labels:     cloneLabels(in.Labels),
		CreatedAt:  time.Now().UTC(),
	}

	if err := r.writeManifestFile(m); err != nil {
		return Manifest{}, err
	}
	if err := r.upsertDB(ctx, m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Resolve looks up "name@version" or, if version is omitted, the highest registered semver for "name".
func (r *Registry) Resolve(ctx context.Context, rawRef string) (Manifest, error) {
	ref, err := ParseRef(rawRef)
	if err != nil {
		return Manifest{}, err
	}
	if ref.HasVersion {
		p := r.manifestPath(ref.Name, ref.Version)
		raw, err := os.ReadFile(p) // #nosec G304 -- ref.Name and ref.Version validated strictly by ParseRef
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return Manifest{}, fmt.Errorf("%w: %s@%s", ErrNotFound, ref.Name, ref.Version)
			}
			return Manifest{}, fmt.Errorf("read manifest %s@%s: %w", ref.Name, ref.Version, err)
		}
		var m Manifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return Manifest{}, fmt.Errorf("parse manifest %s@%s: %w", ref.Name, ref.Version, err)
		}
		return m, nil
	}

	all, err := r.List(ctx)
	if err != nil {
		return Manifest{}, err
	}
	var matches []Manifest
	for _, m := range all {
		if m.Name == ref.Name {
			matches = append(matches, m)
		}
	}
	if len(matches) == 0 {
		return Manifest{}, fmt.Errorf("%w: %s", ErrNotFound, ref.Name)
	}
	slices.SortFunc(matches, func(a, b Manifest) int {
		return CompareSemver(b.Version, a.Version)
	})
	return matches[0], nil
}

// List returns all registered images sorted by name ascending, semantic version descending.
func (r *Registry) List(ctx context.Context) ([]Manifest, error) {
	nameDirs, err := os.ReadDir(r.imagesDir)
	if err != nil {
		return nil, fmt.Errorf("read images dir: %w", err)
	}

	var out []Manifest
	for _, nd := range nameDirs {
		if !nd.IsDir() || ValidateName(nd.Name()) != nil {
			continue
		}
		verDir := filepath.Join(r.imagesDir, nd.Name())
		files, err := os.ReadDir(verDir)
		if err != nil {
			return nil, fmt.Errorf("read image versions for %q: %w", nd.Name(), err)
		}
		for _, vf := range files {
			if vf.IsDir() {
				continue
			}
			ver, ok := strings.CutSuffix(vf.Name(), ".json")
			if !ok {
				continue
			}
			if _, err := ParseSemver(ver); err != nil {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(verDir, vf.Name())) // #nosec G304 -- validated name and semver
			if err != nil {
				return nil, fmt.Errorf("read image manifest %s/%s: %w", nd.Name(), vf.Name(), err)
			}
			var m Manifest
			if err := json.Unmarshal(raw, &m); err != nil {
				return nil, fmt.Errorf("parse image manifest %s/%s: %w", nd.Name(), vf.Name(), err)
			}
			out = append(out, m)
		}
	}

	slices.SortFunc(out, func(a, b Manifest) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return CompareSemver(b.Version, a.Version)
	})
	_ = ctx
	return out, nil
}

// Inspect resolves an image reference and loads layer metadata and aggregated SBOM packages
// using fast verification on each layer.
func (r *Registry) Inspect(ctx context.Context, rawRef string) (Details, error) {
	return r.inspect(ctx, rawRef, false)
}

// Verify resolves an image reference and performs full byte-level SHA-256 verification of every layer.
func (r *Registry) Verify(ctx context.Context, rawRef string) (Details, error) {
	return r.inspect(ctx, rawRef, true)
}

func (r *Registry) inspect(ctx context.Context, rawRef string, full bool) (Details, error) {
	m, err := r.Resolve(ctx, rawRef)
	if err != nil {
		return Details{}, err
	}
	if len(m.Layers) == 0 || len(m.Layers) > MaxLayers {
		return Details{}, fmt.Errorf("%w: invalid layer count %d", ErrInvalidLayers, len(m.Layers))
	}

	metas := make([]layers.Meta, 0, len(m.Layers))
	var toolchains []string
	var totalBytes int64
	var pkgs []layers.Package

	for _, d := range m.Layers {
		var lm layers.Meta
		if full {
			lm, err = r.layerStore.VerifyFull(ctx, d)
		} else {
			lm, err = r.layerStore.VerifyFast(ctx, d)
		}
		if err != nil {
			return Details{}, fmt.Errorf("layer %s: %w", d, err)
		}
		metas = append(metas, lm)
		totalBytes += lm.SizeBytes
		if lm.Kind == layers.KindToolchain {
			toolchains = append(toolchains, lm.Name)
		}
		pkgs = append(pkgs, lm.SBOM.Packages...)
	}

	return Details{
		Manifest:   m,
		Layers:     metas,
		Toolchains: toolchains,
		TotalBytes: totalBytes,
		Packages:   pkgs,
		Verified:   true,
		Labels:     cloneLabels(m.Labels),
	}, nil
}

// Delete removes a registered image manifest if no active sandbox depends on it.
// Layers remain intact until explicit GC.
func (r *Registry) Delete(ctx context.Context, rawRef string) (Manifest, error) {
	ref, err := ParseRef(rawRef)
	if err != nil {
		return Manifest{}, err
	}
	m, err := r.Resolve(ctx, rawRef)
	if err != nil {
		return Manifest{}, err
	}

	if err := r.ensureNotUsedBySandbox(ctx, m); err != nil {
		return Manifest{}, err
	}

	p := r.manifestPath(m.Name, m.Version)
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return Manifest{}, fmt.Errorf("remove manifest %s: %w", p, err)
	}
	_ = os.Remove(filepath.Join(r.imagesDir, m.Name))

	if r.db != nil {
		if _, err := r.db.DB().ExecContext(ctx, `DELETE FROM images WHERE name = ? AND version = ?`, m.Name, m.Version); err != nil {
			return Manifest{}, fmt.Errorf("delete image %s@%s from db: %w", m.Name, m.Version, err)
		}
	}
	_ = ref
	return m, nil
}

// GC collects unreferenced immutable layers that are no longer cited by any registered image manifest.
func (r *Registry) GC(ctx context.Context) (GCResult, error) {
	all, err := r.List(ctx)
	if err != nil {
		return GCResult{}, err
	}
	referenced := make(map[string]struct{})
	for _, m := range all {
		if m.BaseDigest != "" {
			referenced[m.BaseDigest] = struct{}{}
		}
		for _, d := range m.Layers {
			if d != "" {
				referenced[d] = struct{}{}
			}
		}
	}

	deleted, err := r.layerStore.GC(ctx, referenced)
	if err != nil {
		return GCResult{}, err
	}
	if r.verifier != nil {
		for _, d := range deleted {
			r.verifier.Invalidate(d)
		}
	}
	return GCResult{DeletedLayers: deleted}, nil
}

// ResolveToolchain resolves a toolchain specifier ("name", "name@version", or 64-char digest)
// to a stored toolchain layer Meta without yet trusting its on-disk tree (verified in PrepareMount).
func (r *Registry) ResolveToolchain(ctx context.Context, rawRef string) (layers.Meta, error) {
	trimmed := strings.TrimSpace(rawRef)
	if layers.ValidateDigest(trimmed) == nil {
		all, err := r.layerStore.List(ctx)
		if err != nil {
			return layers.Meta{}, err
		}
		for _, m := range all {
			if m.Digest == trimmed {
				if m.Kind != layers.KindToolchain {
					return layers.Meta{}, fmt.Errorf("%w: layer %s has kind %q, want %q", ErrInvalidLayers, trimmed, m.Kind, layers.KindToolchain)
				}
				return m, nil
			}
		}
		return layers.Meta{}, fmt.Errorf("%w: toolchain digest %s", layers.ErrNotFound, trimmed)
	}

	ref, err := ParseRef(trimmed)
	if err != nil {
		return layers.Meta{}, err
	}
	all, err := r.layerStore.List(ctx)
	if err != nil {
		return layers.Meta{}, err
	}
	var matches []layers.Meta
	for _, m := range all {
		if m.Kind != layers.KindToolchain || m.Name != ref.Name {
			continue
		}
		if ref.HasVersion && m.Version != ref.Version {
			continue
		}
		matches = append(matches, m)
	}
	if len(matches) == 0 {
		return layers.Meta{}, fmt.Errorf("%w: toolchain %s", layers.ErrNotFound, trimmed)
	}
	slices.SortFunc(matches, func(a, b layers.Meta) int {
		if c := CompareSemver(b.Version, a.Version); c != 0 {
			return c
		}
		return strings.Compare(a.Digest, b.Digest)
	})
	return matches[0], nil
}

// PrepareMount resolves imageRef and optional sandbox toolchains into an ordered [base, toolchains...]
// stack, enforces <= MaxLayers (10), and verifies every layer via MountVerifier before returning
// mountable diff paths. Any tampered or unsealed layer refuses the mount.
func (r *Registry) PrepareMount(ctx context.Context, imageRef string, extraToolchains ...string) ([]layers.VerifiedMountLayer, error) {
	m, err := r.Resolve(ctx, imageRef)
	if err != nil {
		return nil, err
	}
	if len(m.Layers) == 0 {
		return nil, fmt.Errorf("%w: image %s has no layers", ErrInvalidLayers, m.Reference())
	}

	digests := make([]string, 0, len(m.Layers)+len(extraToolchains))
	digests = append(digests, m.Layers...)
	seen := make(map[string]struct{}, len(m.Layers)+len(extraToolchains))
	for _, d := range m.Layers {
		seen[d] = struct{}{}
	}

	for _, tcRef := range extraToolchains {
		meta, err := r.ResolveToolchain(ctx, tcRef)
		if err != nil {
			return nil, fmt.Errorf("resolve toolchain %q: %w", tcRef, err)
		}
		if _, dup := seen[meta.Digest]; dup {
			return nil, fmt.Errorf("%w: duplicate toolchain layer %q (%s)", ErrInvalidLayers, tcRef, meta.Digest)
		}
		seen[meta.Digest] = struct{}{}
		digests = append(digests, meta.Digest)
	}

	if len(digests) > MaxLayers {
		return nil, fmt.Errorf("%w: %d lower layers exceeds max %d", ErrTooManyLayers, len(digests), MaxLayers)
	}

	return r.verifier.VerifyStackBeforeMount(ctx, digests)
}

func (r *Registry) ensureNotUsedBySandbox(ctx context.Context, m Manifest) error {
	if r.db == nil {
		return nil
	}
	var count int
	if err := r.db.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM sandboxes WHERE deleted_at IS NULL AND image = ?`,
		m.Reference(),
	).Scan(&count); err != nil {
		return fmt.Errorf("check sandbox references for %s: %w", m.Reference(), err)
	}
	if count > 0 {
		return fmt.Errorf("%w: %d active sandbox(es) reference %s", ErrInUse, count, m.Reference())
	}

	// If this is the last registered version of m.Name, also block deletion if any sandbox pins bare m.Name.
	all, err := r.List(ctx)
	if err != nil {
		return err
	}
	otherVersions := 0
	for _, other := range all {
		if other.Name == m.Name && other.Version != m.Version {
			otherVersions++
		}
	}
	if otherVersions == 0 {
		if err := r.db.DB().QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM sandboxes WHERE deleted_at IS NULL AND image = ?`,
			m.Name,
		).Scan(&count); err != nil {
			return fmt.Errorf("check bare image references for %s: %w", m.Name, err)
		}
		if count > 0 {
			return fmt.Errorf("%w: %d active sandbox(es) reference %s", ErrInUse, count, m.Name)
		}
	}
	return nil
}

func (r *Registry) manifestPath(name, version string) string {
	return filepath.Join(r.imagesDir, name, version+".json")
}

func (r *Registry) writeManifestFile(m Manifest) error {
	nameDir := filepath.Join(r.imagesDir, m.Name)
	if err := os.MkdirAll(nameDir, 0o755); err != nil { // #nosec G301 -- traversable images/<name> directory
		return fmt.Errorf("create image dir %q: %w", nameDir, err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal image manifest: %w", err)
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(nameDir, "."+m.Version+".json.tmp-*")
	if err != nil {
		return fmt.Errorf("create temp manifest: %w", err)
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp manifest: %w", err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp manifest: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp manifest: %w", err)
	}
	target := r.manifestPath(m.Name, m.Version)
	if err := os.Rename(tmpPath, target); err != nil {
		return fmt.Errorf("publish manifest %s: %w", target, err)
	}
	cleanupTmp = false
	return nil
}

func (r *Registry) upsertDB(ctx context.Context, m Manifest) error {
	if r.db == nil {
		return nil
	}
	layersJSON, err := json.Marshal(m.Layers)
	if err != nil {
		return err
	}
	labelsJSON, err := json.Marshal(nonNilLabels(m.Labels))
	if err != nil {
		return err
	}
	return r.db.Tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `
			INSERT INTO images(id, name, version, base_digest, layers_json, labels_json, created_at)
			VALUES(?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(name, version) DO UPDATE SET
				base_digest = excluded.base_digest,
				layers_json = excluded.layers_json,
				labels_json = excluded.labels_json`,
			m.ID,
			m.Name,
			m.Version,
			m.BaseDigest,
			string(layersJSON),
			string(labelsJSON),
			m.CreatedAt.UTC().UnixNano(),
		)
		return err
	})
}

func newImageID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "img_" + hex.EncodeToString(b[:]), nil
}

func cloneLabels(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func nonNilLabels(in map[string]string) map[string]string {
	if in == nil {
		return map[string]string{}
	}
	return in
}
