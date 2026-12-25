//go:build !linux

package snapshot

import (
	"context"
	"os"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
)

// Scan is only supported on Linux hosts with openat2.
func Scan(_ context.Context, _ *ScanRequest) (ScanStats, error) {
	return ScanStats{}, ErrUnsupportedOS
}

// SyncSubdir is only supported on Linux hosts.
func SyncSubdir(_, _ string) error {
	return ErrUnsupportedOS
}

// VerifyFileExtents is only supported on Linux hosts.
func VerifyFileExtents(_ context.Context, _ *os.File, _ int64, _ chunker.Config, _ keys.DerivedKey, _ []manifest.Extent) (bool, error) {
	return false, ErrUnsupportedOS
}
