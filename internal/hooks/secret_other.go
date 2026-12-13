//go:build !linux

package hooks

import (
	"fmt"
	"runtime"
)

// ValidateSecretFile is unsupported on non-Linux hosts.
func ValidateSecretFile(_, _ string) error {
	return fmt.Errorf("%w: hook secret loading is only supported on Linux (current OS %s)", ErrInvalidSecretRef, runtime.GOOS)
}

// LoadSecret is unsupported on non-Linux hosts.
func LoadSecret(_, _ string) (SecretBytes, error) {
	return nil, fmt.Errorf("%w: hook secret loading is only supported on Linux (current OS %s)", ErrInvalidSecretRef, runtime.GOOS)
}
