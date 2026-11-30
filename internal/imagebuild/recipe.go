package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
)

// RecipeAPIVersion is the supported recipe schema version.
const RecipeAPIVersion = "strata.image/v1"

var (
	pkgNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)
	suitePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
)

// Recipe defines a declarative YAML/JSON build specification for a base or toolchain layer.
type Recipe struct {
	APIVersion string            `yaml:"api_version" json:"api_version"`
	Kind       layers.Kind       `yaml:"kind" json:"kind"`
	Name       string            `yaml:"name" json:"name"`
	Version    string            `yaml:"version" json:"version"`
	Arch       string            `yaml:"arch,omitempty" json:"arch,omitempty"`
	ImageName  string            `yaml:"image_name,omitempty" json:"image_name,omitempty"`
	Base       *BaseSpec         `yaml:"base,omitempty" json:"base,omitempty"`
	Toolchain  *ToolchainSpec    `yaml:"toolchain,omitempty" json:"toolchain,omitempty"`
	Labels     map[string]string `yaml:"labels,omitempty" json:"labels,omitempty"`
}

// BaseSpec configures an mmdebstrap-built Ubuntu rootfs layer.
type BaseSpec struct {
	Suite               string   `yaml:"suite" json:"suite"`
	Variant             string   `yaml:"variant,omitempty" json:"variant,omitempty"`
	Mirror              string   `yaml:"mirror" json:"mirror"`
	Components          []string `yaml:"components,omitempty" json:"components,omitempty"`
	Packages            []string `yaml:"packages" json:"packages"`
	Locale              string   `yaml:"locale,omitempty" json:"locale,omitempty"`
	StripCaps           []string `yaml:"strip_caps,omitempty" json:"strip_caps,omitempty"`
	InstallStrataInit   bool     `yaml:"install_strata_init,omitempty" json:"install_strata_init,omitempty"`
	StrataInitContainer string   `yaml:"strata_init_container_path,omitempty" json:"strata_init_container_path,omitempty"`
	CustomizeCommands   []string `yaml:"customize_commands,omitempty" json:"customize_commands,omitempty"`
}

// ToolchainArtifact describes a pinned, SHA-256 verified upstream binary archive.
type ToolchainArtifact struct {
	Arch         string `yaml:"arch" json:"arch"`
	URL          string `yaml:"url" json:"url"`
	SHA256       string `yaml:"sha256" json:"sha256"`
	SHA256Source string `yaml:"sha256_source" json:"sha256_source"`
	Filename     string `yaml:"filename,omitempty" json:"filename,omitempty"`
}

// ToolchainSpec defines a self-contained non-apt toolchain installed under /opt/strata/toolchains/<name>.
type ToolchainSpec struct {
	TargetDir       string              `yaml:"target_dir" json:"target_dir"`
	ProfileDName    string              `yaml:"profile_d_name" json:"profile_d_name"`
	ProfileDScript  string              `yaml:"profile_d_script" json:"profile_d_script"`
	EnvAppend       map[string]string   `yaml:"env_append,omitempty" json:"env_append,omitempty"`
	Artifacts       []ToolchainArtifact `yaml:"artifacts" json:"artifacts"`
	InstallCommands []string            `yaml:"install_commands" json:"install_commands"`
	SmokeCommand    string              `yaml:"smoke_command,omitempty" json:"smoke_command,omitempty"`
}

// LoadRecipe reads, parses, and validates a YAML or JSON recipe file.
func LoadRecipe(path string) (Recipe, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) // #nosec G304 -- user-supplied recipe file path
	if err != nil {
		return Recipe{}, fmt.Errorf("read recipe %q: %w", path, err)
	}
	return ParseRecipe(raw)
}

// ParseRecipe unmarshals a YAML or JSON recipe, applies defaults, and validates all fields.
func ParseRecipe(raw []byte) (Recipe, error) {
	var r Recipe
	if err := yaml.Unmarshal(raw, &r); err != nil {
		return Recipe{}, fmt.Errorf("parse recipe YAML: %w", err)
	}
	r.applyDefaults()
	if err := r.Validate(); err != nil {
		return Recipe{}, err
	}
	return r, nil
}

func (r *Recipe) applyDefaults() {
	if r.Arch == "" {
		r.Arch = runtime.GOARCH
	}
	if r.ImageName == "" && r.Kind == layers.KindBase {
		r.ImageName = r.Name
	}
	if r.Base != nil {
		if r.Base.Variant == "" {
			r.Base.Variant = "minbase"
		}
		if len(r.Base.Components) == 0 {
			r.Base.Components = []string{"main", "universe"}
		}
		if r.Base.Locale == "" {
			r.Base.Locale = "C.UTF-8"
		}
		if r.Base.InstallStrataInit && r.Base.StrataInitContainer == "" {
			r.Base.StrataInitContainer = "/sbin/strata-init"
		}
	}
}

// Validate checks recipe structural invariants, names, semver, and arch settings.
func (r Recipe) Validate() error {
	if r.APIVersion != RecipeAPIVersion {
		return fmt.Errorf("unsupported recipe api_version %q (expected %q)", r.APIVersion, RecipeAPIVersion)
	}
	if err := layers.ValidateKind(r.Kind); err != nil {
		return err
	}
	if err := images.ValidateName(r.Name); err != nil {
		return err
	}
	if _, err := images.ParseSemver(r.Version); err != nil {
		return err
	}
	if r.Arch != "amd64" && r.Arch != "arm64" {
		return fmt.Errorf("unsupported recipe arch %q (expected amd64 or arm64)", r.Arch)
	}

	switch r.Kind {
	case layers.KindBase:
		if r.Base == nil {
			return errors.New("base recipe requires 'base' section")
		}
		if r.Toolchain != nil {
			return errors.New("base recipe must not contain 'toolchain' section")
		}
		if !suitePattern.MatchString(r.Base.Suite) {
			return fmt.Errorf("invalid base suite %q", r.Base.Suite)
		}
		if !strings.HasPrefix(r.Base.Mirror, "http://") && !strings.HasPrefix(r.Base.Mirror, "https://") {
			return fmt.Errorf("invalid base mirror %q (expected http:// or https://)", r.Base.Mirror)
		}
		for _, p := range r.Base.Packages {
			if !pkgNamePattern.MatchString(p) {
				return fmt.Errorf("invalid package name %q", p)
			}
		}
		for _, capPath := range r.Base.StripCaps {
			if !strings.HasPrefix(capPath, "/") || strings.Contains(capPath, "..") {
				return fmt.Errorf("invalid strip_caps path %q (must be absolute without ..)", capPath)
			}
		}
		if r.Base.InstallStrataInit {
			if !strings.HasPrefix(r.Base.StrataInitContainer, "/") || strings.Contains(r.Base.StrataInitContainer, "..") {
				return fmt.Errorf("invalid strata_init_container_path %q", r.Base.StrataInitContainer)
			}
		}

	case layers.KindToolchain:
		if r.Toolchain == nil {
			return errors.New("toolchain recipe requires 'toolchain' section")
		}
		if r.Base != nil {
			return errors.New("toolchain recipe must not contain 'base' section")
		}
		if !strings.HasPrefix(r.Toolchain.TargetDir, "/opt/strata/toolchains/") || strings.Contains(r.Toolchain.TargetDir, "..") {
			return fmt.Errorf("toolchain target_dir %q must stay under /opt/strata/toolchains/", r.Toolchain.TargetDir)
		}
		if strings.TrimSpace(r.Toolchain.ProfileDName) == "" || strings.ContainsAny(r.Toolchain.ProfileDName, `/\`) || strings.Contains(r.Toolchain.ProfileDName, "..") {
			return fmt.Errorf("invalid toolchain profile_d_name %q", r.Toolchain.ProfileDName)
		}
		if !strings.HasPrefix(r.Toolchain.ProfileDName, "strata-") || !strings.HasSuffix(r.Toolchain.ProfileDName, ".sh") {
			return fmt.Errorf("toolchain profile_d_name %q must follow strata-<name>.sh", r.Toolchain.ProfileDName)
		}
		for _, art := range r.Toolchain.Artifacts {
			if art.Arch != "amd64" && art.Arch != "arm64" {
				return fmt.Errorf("invalid artifact arch %q", art.Arch)
			}
			if !strings.HasPrefix(art.URL, "https://") {
				return fmt.Errorf("toolchain artifact URL %q must use https://", art.URL)
			}
			if err := layers.ValidateDigest(art.SHA256); err != nil {
				return fmt.Errorf("toolchain artifact %s sha256: %w", art.URL, err)
			}
			if strings.TrimSpace(art.SHA256Source) == "" {
				return fmt.Errorf("toolchain artifact %s must document sha256_source", art.URL)
			}
		}
		if len(r.Toolchain.InstallCommands) == 0 {
			return errors.New("toolchain recipe requires install_commands")
		}
	}

	return nil
}

// CacheKey computes a deterministic SHA-256 cache key for this recipe and extra input digests
// (e.g., the compiled strata-init binary SHA-256).
func (r Recipe) CacheKey(extraDigests ...string) (string, error) {
	clone := r
	if r.Base != nil {
		bCopy := *r.Base
		bCopy.Packages = slices.Clone(r.Base.Packages)
		slices.Sort(bCopy.Packages)
		bCopy.StripCaps = slices.Clone(r.Base.StripCaps)
		slices.Sort(bCopy.StripCaps)
		clone.Base = &bCopy
	}
	payload := struct {
		Recipe Recipe   `json:"recipe"`
		Extra  []string `json:"extra,omitempty"`
	}{
		Recipe: clone,
		Extra:  extraDigests,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
