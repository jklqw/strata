//go:build !linux

package runtime

import (
	"context"
	"fmt"
	"os"

	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/snapshot"
)

type fileExtentsVerifierFn func(ctx context.Context, f *os.File, fileSize int64, expected []manifest.Extent) (bool, error)

func moveDirsToTrashRooted(_, _ string, _ []string) error {
	return fmt.Errorf("eviction filesystem operations require linux")
}

func restoreDirsFromTrashRooted(_, _ string, _ []string) error {
	return fmt.Errorf("eviction filesystem operations require linux")
}

func removeSubdirRooted(_, _ string) error {
	return fmt.Errorf("eviction filesystem operations require linux")
}

func ensureSubdirsRooted(_ string, _ []string, _, _ uint32) error {
	return fmt.Errorf("eviction filesystem operations require linux")
}

func isScopeTreeCurrentRooted(_ context.Context, _ string, _ manifest.ScopeKind, _ int64, _ map[string]snapshot.FileIndexRecord) (bool, string, error) {
	return false, "requires linux", nil
}

func verifyScopeTreeInTrashRooted(_ context.Context, _, _ string, _ manifest.ScopeKind, _ int64, _ map[string]snapshot.FileIndexRecord, _ fileExtentsVerifierFn) (bool, string, error) {
	return false, "requires linux", nil
}
