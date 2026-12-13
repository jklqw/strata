package hooks

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	// MinSecretBytes enforces at least 128 bits of key material for webhook HMAC signing.
	MinSecretBytes = 16
	// MaxSecretBytes bounds secret file reads against accidentally pointing to large files.
	MaxSecretBytes = 4096
)

var (
	// ErrInvalidSecretRef indicates hooks.secret_ref fails path confinement, ownership, mode, or size validation.
	ErrInvalidSecretRef = errors.New("hooks: invalid secret_ref")
)

// ResolveSecretRelPath normalizes secretRef into a clean relative path guaranteed to stay inside secretsDir.
// Rejects empty strings, control bytes, traversal (".."), and absolute paths outside secretsDir.
func ResolveSecretRelPath(secretsDir, secretRef string) (string, error) {
	if strings.TrimSpace(secretsDir) == "" {
		return "", fmt.Errorf("%w: hooks.secrets_dir is not configured", ErrInvalidSecretRef)
	}
	if strings.ContainsAny(secretRef, "\x00\r\n\t") {
		return "", fmt.Errorf("%w: contains control characters", ErrInvalidSecretRef)
	}
	ref := strings.TrimSpace(secretRef)
	if ref == "" {
		return "", fmt.Errorf("%w: secret_ref is required", ErrInvalidSecretRef)
	}

	cleanRoot := filepath.Clean(secretsDir)
	var rel string
	if filepath.IsAbs(ref) {
		r, err := filepath.Rel(cleanRoot, filepath.Clean(ref))
		if err != nil {
			return "", fmt.Errorf("%w: outside secrets_dir", ErrInvalidSecretRef)
		}
		rel = r
	} else {
		rel = filepath.Clean(ref)
	}

	slashRel := filepath.ToSlash(rel)
	if slashRel == "." || slashRel == ".." || strings.HasPrefix(slashRel, "../") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: path escapes secrets_dir", ErrInvalidSecretRef)
	}
	return rel, nil
}
