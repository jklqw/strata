//go:build !linux

package checkpoint

import "github.com/jklqw/strata/internal/manifest"

func extractPackageStateOS(_, _ string, _ map[string]struct{}, _ *manifest.PackageManifest) error {
	return nil
}
