package rebase

import (
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/jklqw/strata/internal/images"
	"github.com/jklqw/strata/internal/layers"
	"github.com/jklqw/strata/internal/manifest"
)

var (
	// RebaseDpkgExcludedPatterns documents the upper-layer dpkg/apt paths excluded during rebase
	// because OverlayFS upper's /var/lib/dpkg/status would otherwise shadow the new base image's
	// package database and corrupt apt/dpkg resolution.
	RebaseDpkgExcludedPatterns = []string{
		"var/lib/dpkg",
		"var/lib/dpkg/*",
		"var/lib/apt",
		"var/lib/apt/*",
		"var/cache/apt",
		"var/cache/apt/*",
	}

	forbiddenEtcAllowPaths = []string{
		"etc/passwd",
		"etc/passwd-",
		"etc/group",
		"etc/group-",
		"etc/shadow",
		"etc/shadow-",
		"etc/gshadow",
		"etc/gshadow-",
		"etc/sudoers",
		"etc/sudoers.d",
		"etc/hostname",
		"etc/hosts",
		"etc/resolv.conf",
		"etc/fstab",
		"etc/mtab",
		"etc/apt",
	}
)

// ValidateEtcAllowList validates explicit caller-supplied /etc carry-over paths or prefix globs.
func ValidateEtcAllowList(paths []string) ([]string, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	if len(paths) > 128 {
		return nil, fmt.Errorf("%w: etc_allow_list exceeds 128 entries", ErrInvalidRequest)
	}
	out := make([]string, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		p = strings.TrimPrefix(p, "/")
		p = strings.TrimSuffix(p, "/")
		if p == "" || p == "etc" || strings.ContainsRune(p, 0) || strings.Contains(p, "..") {
			return nil, fmt.Errorf("%w: invalid etc_allow_list entry %q", ErrInvalidRequest, raw)
		}
		if !strings.HasPrefix(p, "etc/") {
			p = "etc/" + p
		}
		clean := path.Clean(p)
		if !strings.HasPrefix(clean, "etc/") || len(clean) > 512 {
			return nil, fmt.Errorf("%w: invalid etc_allow_list entry %q", ErrInvalidRequest, raw)
		}
		for _, bad := range forbiddenEtcAllowPaths {
			if clean == bad || strings.HasPrefix(clean, bad+"/") {
				return nil, fmt.Errorf("%w: %q is protected and cannot be carried across rebase", ErrInvalidRequest, clean)
			}
		}
		if _, ok := seen[clean]; !ok {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	slices.Sort(out)
	return out, nil
}

// matchesEtcAllowList reports whether relPath (relative without leading slash) is matched by allow.
func matchesEtcAllowList(relPath string, allow []string) bool {
	if len(allow) == 0 {
		return false
	}
	for _, a := range allow {
		if relPath == a || strings.HasPrefix(relPath, a+"/") {
			return true
		}
	}
	return false
}

// isEtcAllowAncestor reports whether an ancestor directory ("etc" or "etc/foo") must be preserved
// so allowed paths beneath it can materialize cleanly.
func isEtcAllowAncestor(relPath string, allow []string) bool {
	if len(allow) == 0 {
		return false
	}
	if relPath == "etc" {
		return true
	}
	pref := relPath + "/"
	for _, a := range allow {
		if strings.HasPrefix(a, pref) {
			return true
		}
	}
	return false
}

// ShouldExcludeSystemEntry determines whether relPath from the source system checkpoint upper
// must be excluded during rebase re-seal, and whether it is a reportable dropped /etc path.
func ShouldExcludeSystemEntry(relPath string, isDir bool, allowEtc []string) (exclude bool, reportEtcDropped bool) {
	if isDpkgOrAptDBPath(relPath) {
		return true, false
	}
	if relPath == "etc" {
		return !isEtcAllowAncestor(relPath, allowEtc), false
	}
	if strings.HasPrefix(relPath, "etc/") {
		if matchesEtcAllowList(relPath, allowEtc) {
			return false, false
		}
		if isDir && isEtcAllowAncestor(relPath, allowEtc) {
			return false, false
		}
		return true, true
	}
	return false, false
}

func isDpkgOrAptDBPath(relPath string) bool {
	for _, root := range []string{"var/lib/dpkg", "var/lib/apt", "var/cache/apt"} {
		if relPath == root || strings.HasPrefix(relPath, root+"/") {
			return true
		}
	}
	return false
}

// ComputePlan computes a dry-run / preflight rebase Plan from the checkpoint's PackageManifest,
// target image details, scanned /etc entries from the source checkpoint, and explicit etcAllowList.
func ComputePlan(
	src *manifest.PackageManifest,
	toImg images.Details,
	srcEtcPaths []string,
	etcAllowList []string,
) (Plan, error) {
	if src == nil {
		return Plan{}, fmt.Errorf("%w: checkpoint lacks package manifest metadata (take a fresh system checkpoint first)", ErrConflict)
	}
	validAllow, err := ValidateEtcAllowList(etcAllowList)
	if err != nil {
		return Plan{}, err
	}

	toBasePkgs := make(map[string]layers.Package, len(toImg.Packages))
	for _, p := range toImg.Packages {
		toBasePkgs[p.Name] = p
	}

	srcPkgMap := make(map[string]manifest.PackageEntry, len(src.Packages))
	for _, p := range src.Packages {
		srcPkgMap[p.Name] = p
	}

	manualSet := make(map[string]struct{}, len(src.ManualPackages))
	var (
		toInstall     []string
		alreadyInBase []PackageChange
		conflicts     []string
	)
	for _, name := range src.ManualPackages {
		if _, dup := manualSet[name]; dup {
			continue
		}
		manualSet[name] = struct{}{}
		if !manifest.ValidateDebianPackageName(name) {
			conflicts = append(conflicts, fmt.Sprintf("invalid manual package name %q", name))
			continue
		}
		oldVer := srcPkgMap[name].Version
		if targetPkg, inBase := toBasePkgs[name]; inBase {
			alreadyInBase = append(alreadyInBase, PackageChange{
				Name:           name,
				FromVersion:    oldVer,
				ToVersion:      targetPkg.Version,
				VersionChanged: oldVer != "" && targetPkg.Version != "" && oldVer != targetPkg.Version,
			})
			continue
		}
		toInstall = append(toInstall, name)
	}
	slices.Sort(toInstall)
	slices.SortFunc(alreadyInBase, func(a, b PackageChange) int {
		return strings.Compare(a.Name, b.Name)
	})

	// Report base/library divergence (non-manual packages present in both with different versions
	// or present in old base/checkpoint but missing in target base).
	var drift []PackageChange
	for _, p := range src.Packages {
		if _, isManual := manualSet[p.Name]; isManual {
			continue
		}
		if tp, ok := toBasePkgs[p.Name]; ok {
			if tp.Version != p.Version {
				drift = append(drift, PackageChange{
					Name:           p.Name,
					FromVersion:    p.Version,
					ToVersion:      tp.Version,
					VersionChanged: true,
				})
			}
		} else {
			drift = append(drift, PackageChange{
				Name:        p.Name,
				FromVersion: p.Version,
				Note:        "not in target base SBOM (likely auto-dependency or removed base package)",
			})
		}
	}
	slices.SortFunc(drift, func(a, b PackageChange) int {
		return strings.Compare(a.Name, b.Name)
	})
	if len(drift) > 200 {
		drift = drift[:200]
	}

	var carried, dropped []string
	for _, p := range srcEtcPaths {
		if matchesEtcAllowList(p, validAllow) {
			carried = append(carried, p)
		} else {
			dropped = append(dropped, p)
		}
	}
	slices.Sort(carried)
	slices.Sort(dropped)
	totalDropped := len(dropped)
	droppedTrunc := false
	if len(dropped) > MaxEtcReportedPaths {
		dropped = dropped[:MaxEtcReportedPaths]
		droppedTrunc = true
	}

	var warnings []string
	warnings = append(warnings, "EXPERIMENTAL: best-effort rebase creates a new sandbox from checkpoints without mutating the source sandbox; dpkg/apt DB files in upper/ are excluded and manual packages are replayed via apt-get install")
	if len(src.AptSources) > 1 {
		warnings = append(warnings, fmt.Sprintf("source sandbox had %d apt source files; custom apt sources are not copied automatically unless explicitly allow-listed", len(src.AptSources)))
	}
	for _, w := range src.Warnings {
		warnings = append(warnings, "source_manifest: "+w)
	}

	return Plan{
		Experimental:               true,
		FromImage:                  src.Image,
		ToImage:                    toImg.Manifest.Reference(),
		ToInstall:                  toInstall,
		AlreadyInBase:              alreadyInBase,
		BaseVersionDrift:           drift,
		Conflicts:                  conflicts,
		DpkgDBExcludedPatterns:     append([]string(nil), RebaseDpkgExcludedPatterns...),
		DpkgExclusionRationale:     "OverlayFS upper /var/lib/dpkg/status shadows the new base image dpkg DB; excluding upper dpkg/apt DB files prevents corrupting the new base package state before replaying manual installs.",
		EtcAllowList:               validAllow,
		EtcCarriedOver:             carried,
		EtcNotCarriedOver:          dropped,
		EtcNotCarriedOverTotal:     totalDropped,
		EtcNotCarriedOverTruncated: droppedTrunc,
		SourceAptSourcesCount:      len(src.AptSources),
		SourceAptKeyringsCount:     len(src.AptKeyrings),
		Warnings:                   warnings,
	}, nil
}
