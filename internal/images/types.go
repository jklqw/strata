package images

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/layers"
)

// MaxLayers enforces the §8 OverlayFS upper limit on combined base + toolchain lower layers.
const MaxLayers = 10

var (
	// ErrNotFound is returned when an image or version does not exist in the registry.
	ErrNotFound = errors.New("image not found")
	// ErrInvalidRef is returned when an image name, semantic version, or reference is malformed.
	ErrInvalidRef = errors.New("invalid image reference")
	// ErrAlreadyExists is returned when registering a conflicting manifest for an existing name@version without Overwrite.
	ErrAlreadyExists = errors.New("image version already exists")
	// ErrTooManyLayers is returned when an image exceeds MaxLayers (10).
	ErrTooManyLayers = errors.New("image exceeds maximum lower layer count")
	// ErrInvalidLayers is returned when an image's layer list violates base-first, uniqueness, or integrity rules.
	ErrInvalidLayers = errors.New("invalid image layer stack")
	// ErrInUse is returned when deleting an image still referenced by an active sandbox.
	ErrInUse = errors.New("image is still in use by active sandboxes")
)

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	semverPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$`)
)

// Manifest represents a registered immutable image persisted at images/<name>/<version>.json
// and mirrored in the SQLite images table.
type Manifest struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Version    string            `json:"version"`
	BaseDigest string            `json:"base_digest"`
	Layers     []string          `json:"layers"`
	Labels     map[string]string `json:"labels,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
}

// Reference returns the canonical "name@version" identifier for m.
func (m Manifest) Reference() string {
	return m.Name + "@" + m.Version
}

// Details combines a Manifest with resolved per-layer metadata, toolchain names, and aggregated SBOM.
type Details struct {
	Manifest   Manifest          `json:"manifest"`
	Layers     []layers.Meta     `json:"layers"`
	Toolchains []string          `json:"toolchains,omitempty"`
	TotalBytes int64             `json:"total_bytes"`
	Packages   []layers.Package  `json:"packages,omitempty"`
	Verified   bool              `json:"verified"`
	Labels     map[string]string `json:"labels,omitempty"`
}

// RegisterInput configures registration of a new image version.
type RegisterInput struct {
	Name         string
	Version      string
	LayerDigests []string
	Labels       map[string]string
	Overwrite    bool
}

// Ref represents a parsed image reference ("name" or "name@version").
type Ref struct {
	Name       string
	Version    string
	HasVersion bool
}

// ValidateName verifies that name is a safe image name without path separators.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("%w: invalid image name %q", ErrInvalidRef, name)
	}
	return nil
}

// Semver holds parsed numeric and pre-release components of a semantic version.
type Semver struct {
	Major int
	Minor int
	Patch int
	Pre   string
}

// ParseSemver parses and validates a semantic version string.
func ParseSemver(v string) (Semver, error) {
	m := semverPattern.FindStringSubmatch(v)
	if m == nil {
		return Semver{}, fmt.Errorf("%w: invalid semantic version %q", ErrInvalidRef, v)
	}
	maj, err := strconv.Atoi(m[1])
	if err != nil {
		return Semver{}, fmt.Errorf("%w: %w", ErrInvalidRef, err)
	}
	minV, err := strconv.Atoi(m[2])
	if err != nil {
		return Semver{}, fmt.Errorf("%w: %w", ErrInvalidRef, err)
	}
	pat, err := strconv.Atoi(m[3])
	if err != nil {
		return Semver{}, fmt.Errorf("%w: %w", ErrInvalidRef, err)
	}
	return Semver{Major: maj, Minor: minV, Patch: pat, Pre: m[4]}, nil
}

// CompareSemver compares two semantic version strings (-1, 0, +1).
func CompareSemver(a, b string) int {
	sa, errA := ParseSemver(a)
	sb, errB := ParseSemver(b)
	if errA != nil || errB != nil {
		return strings.Compare(a, b)
	}
	if c := cmp.Compare(sa.Major, sb.Major); c != 0 {
		return c
	}
	if c := cmp.Compare(sa.Minor, sb.Minor); c != 0 {
		return c
	}
	if c := cmp.Compare(sa.Patch, sb.Patch); c != 0 {
		return c
	}
	// Stable releases sort higher than pre-releases per SemVer 2.0.0.
	switch {
	case sa.Pre == "" && sb.Pre == "":
		return 0
	case sa.Pre == "":
		return 1
	case sb.Pre == "":
		return -1
	default:
		return strings.Compare(sa.Pre, sb.Pre)
	}
}

// ParseRef parses "name@version" or "name" strictly.
func ParseRef(raw string) (Ref, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\ \t\r\n") {
		return Ref{}, fmt.Errorf("%w: %q", ErrInvalidRef, raw)
	}
	if strings.Count(trimmed, "@") > 1 {
		return Ref{}, fmt.Errorf("%w: multiple '@' in %q", ErrInvalidRef, raw)
	}
	if name, ver, hasAt := strings.Cut(trimmed, "@"); hasAt {
		if err := ValidateName(name); err != nil {
			return Ref{}, err
		}
		if _, err := ParseSemver(ver); err != nil {
			return Ref{}, err
		}
		return Ref{Name: name, Version: ver, HasVersion: true}, nil
	}
	if err := ValidateName(trimmed); err != nil {
		return Ref{}, err
	}
	return Ref{Name: trimmed}, nil
}
