package checkpoint

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/sandbox"
)

type imageMetadataResolver interface {
	Inspect(ctx context.Context, rawRef string) (images.Details, error)
	PrepareMount(ctx context.Context, imageRef string, toolchains ...string) ([]layers.VerifiedMountLayer, error)
}

func (s *Service) extractSystemPackageManifest(ctx context.Context, sb *sandbox.Sandbox, sbDir string) *manifest.PackageManifest {
	pm := &manifest.PackageManifest{
		ExtractedAt:     time.Now().UTC(),
		ExtractionMode:  "rooted_upper_base_merge",
		Image:           sb.Image,
		BaseImageDigest: sb.Image,
		Toolchains:      append([]string(nil), sb.Toolchains...),
	}
	if ref, err := images.ParseRef(sb.Image); err == nil {
		pm.ImageName = ref.Name
		pm.ImageVersion = ref.Version
	}

	var (
		baseDiffDir string
		baseSBOMSet map[string]struct{}
	)
	if resolver, ok := s.images.(imageMetadataResolver); ok && resolver != nil {
		if det, err := resolver.Inspect(ctx, sb.Image); err == nil {
			pm.ImageName = det.Manifest.Name
			pm.ImageVersion = det.Manifest.Version
			pm.BaseImageDigest = det.Manifest.BaseDigest
			pm.LayerDigests = append([]string(nil), det.Manifest.Layers...)
			if len(det.Packages) > 0 {
				names := make([]string, len(det.Packages))
				vers := make([]string, len(det.Packages))
				arches := make([]string, len(det.Packages))
				baseSBOMSet = make(map[string]struct{}, len(det.Packages))
				for i, p := range det.Packages {
					names[i] = p.Name
					vers[i] = p.Version
					arches[i] = p.Arch
					baseSBOMSet[p.Name] = struct{}{}
				}
				pm.BaseSBOMDigest = manifest.ComputeSBOMDigest(names, vers, arches)
			}
		} else if s.images != nil {
			if im, rErr := s.images.Resolve(ctx, sb.Image); rErr == nil {
				pm.ImageName = im.Name
				pm.ImageVersion = im.Version
				pm.BaseImageDigest = im.BaseDigest
				pm.LayerDigests = append([]string(nil), im.Layers...)
			}
		}
		if mounted, err := resolver.PrepareMount(ctx, sb.Image, sb.Toolchains...); err == nil && len(mounted) > 0 {
			baseDiffDir = mounted[0].DiffDir
			digs := make([]string, len(mounted))
			for i, l := range mounted {
				digs[i] = l.Digest
			}
			pm.LayerDigests = digs
		}
	}

	if err := extractPackageStateOS(sbDir, baseDiffDir, baseSBOMSet, pm); err != nil {
		pm.Warnings = append(pm.Warnings, sanitizeWarning("package manifest partial extraction: "+err.Error()))
	}
	if err := manifest.ValidatePackageManifest(pm); err != nil {
		pm.Warnings = append(pm.Warnings, sanitizeWarning("package manifest sanitized: "+err.Error()))
	}
	return pm
}

func buildFinalPackageEntries(
	pkgs []manifest.PackageEntry,
	extStatesRaw []byte,
	baseSBOMSet map[string]struct{},
) ([]manifest.PackageEntry, []string) {
	hasExtStates := len(extStatesRaw) > 0
	var autoMap map[string]bool
	if hasExtStates {
		autoMap = manifest.ParseUntrustedExtendedStates(extStatesRaw)
	}

	var manual []string
	for i := range pkgs {
		name := pkgs[i].Name
		isManual := false
		if hasExtStates {
			isManual = !autoMap[name]
		} else if len(baseSBOMSet) > 0 {
			_, inBase := baseSBOMSet[name]
			isManual = !inBase
		}
		pkgs[i].Manual = isManual
		if isManual {
			manual = append(manual, name)
		}
	}
	slices.Sort(manual)
	return pkgs, manual
}

func sanitizeWarning(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if len(s) > 256 {
		s = s[:256]
	}
	return s
}
