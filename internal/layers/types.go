package layers

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Kind identifies the role of an immutable layer in an image stack.
type Kind string

const (
	// KindBase identifies an operating-system base rootfs layer (e.g. ubuntu-24.04).
	KindBase Kind = "base"
	// KindToolchain identifies a non-apt composable toolchain layer under /opt/strata/toolchains/.
	KindToolchain Kind = "toolchain"
)

// MarkerVersion is the current schema version of the .sealed integrity marker.
const MarkerVersion = 1

var (
	// ErrNotFound is returned when a requested layer digest does not exist in the store.
	ErrNotFound = errors.New("layer not found")
	// ErrInvalidDigest is returned when a layer digest is not 64 lowercase hex characters.
	ErrInvalidDigest = errors.New("invalid layer digest")
	// ErrUnsealed is returned when a layer directory lacks a valid .sealed marker or immutable permissions.
	ErrUnsealed = errors.New("layer is not sealed")
	// ErrTampered is returned when a layer's files, metadata, permissions, or marker fail integrity verification.
	ErrTampered = errors.New("layer integrity verification failed")
	// ErrInUse is returned when attempting to remove or garbage-collect a layer still referenced by an image.
	ErrInUse = errors.New("layer is still referenced by one or more images")
)

// Package records one installed OS or toolchain package entry in a layer SBOM.
type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
}

// SBOM captures software inventory metadata for a sealed layer (e.g. dpkg-query -W).
type SBOM struct {
	Format   string    `json:"format,omitempty"`
	Packages []Package `json:"packages,omitempty"`
}

// Meta is persisted at layers/<sha256>/meta.json and mirrored in SQLite layers.
type Meta struct {
	Digest       string            `json:"digest"`
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Kind         Kind              `json:"kind"`
	SizeBytes    int64             `json:"size_bytes"`
	FileCount    int64             `json:"file_count"`
	ParentDigest string            `json:"parent_digest,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	SBOM         SBOM              `json:"sbom,omitempty"`
	CreatedAt    time.Time         `json:"created_at"`
}

// SealMarker is persisted at layers/<sha256>/.sealed for cheap first-mount verification.
type SealMarker struct {
	Version    int       `json:"version"`
	Digest     string    `json:"digest"`
	MetaSHA256 string    `json:"meta_sha256"`
	StatDigest string    `json:"stat_digest"`
	EntryCount int64     `json:"entry_count"`
	SizeBytes  int64     `json:"size_bytes"`
	SealedAt   time.Time `json:"sealed_at"`
}

// SealInput supplies descriptive metadata when sealing a staged rootfs tree into the store.
type SealInput struct {
	Name         string
	Version      string
	Kind         Kind
	ParentDigest string
	Labels       map[string]string
	SBOM         SBOM
}

// ValidateDigest validates that digest is a canonical 64-character lowercase SHA-256 hex string
// without path separators, preventing any path traversal under layers/<digest>.
func ValidateDigest(digest string) error {
	if len(digest) != 64 {
		return fmt.Errorf("%w: must be 64 lowercase hex characters", ErrInvalidDigest)
	}
	for i := 0; i < len(digest); i++ {
		c := digest[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
		if !isHex {
			return fmt.Errorf("%w: invalid character %q at offset %d", ErrInvalidDigest, c, i)
		}
	}
	return nil
}

// ValidateKind checks whether k is a supported layer kind.
func ValidateKind(k Kind) error {
	switch k {
	case KindBase, KindToolchain:
		return nil
	default:
		return fmt.Errorf("invalid layer kind %q (expected base or toolchain)", strings.TrimSpace(string(k)))
	}
}
