//go:build !linux

package snapshot

import "context"

// Scan is only supported on Linux hosts with openat2.
func Scan(_ context.Context, _ *ScanRequest) (ScanStats, error) {
	return ScanStats{}, ErrUnsupportedOS
}

// SyncSubdir is only supported on Linux hosts.
func SyncSubdir(_, _ string) error {
	return ErrUnsupportedOS
}
