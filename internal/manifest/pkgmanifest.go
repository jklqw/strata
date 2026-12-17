package manifest

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// MaxPackagesInManifest caps parsed packages stored in Root.PackageManifest.
	MaxPackagesInManifest = 8192
	// MaxAptArtifacts caps tracked apt sources or keyrings in Root.PackageManifest.
	MaxAptArtifacts = 256
	// MaxArtifactNameBytes caps an apt source/keyring relative path length.
	MaxArtifactNameBytes = 256
	// MaxPackageManifestBytes caps marshaled PackageManifest JSON size inside encrypted Root.
	MaxPackageManifestBytes = 768 * 1024
	// MaxDpkgLineBytes bounds single-line allocation while parsing untrusted dpkg status/apt files.
	MaxDpkgLineBytes = 64 * 1024
)

var (
	debPkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	debVersionRe = regexp.MustCompile(`^[0-9A-Za-z.+:~-]{1,128}$`)
	debArchRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	sha256HexRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidateDebianPackageName validates name against Debian package naming rules.
func ValidateDebianPackageName(name string) bool {
	return debPkgNameRe.MatchString(name)
}

// ValidateDebianVersion validates ver against strict printable Debian version syntax.
func ValidateDebianVersion(ver string) bool {
	return debVersionRe.MatchString(ver)
}

// PackageEntry records one validated installed dpkg package and manual flag.
type PackageEntry struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
	Manual  bool   `json:"manual,omitempty"`
}

// ArtifactDigest stores an apt source or keyring name and SHA-256 digest (never file contents).
type ArtifactDigest struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// PackageManifest captures package, apt-source/keyring digest, toolchain, and base metadata
// inside an encrypted ScopeSystem checkpoint Root (no plaintext side channel).
type PackageManifest struct {
	ExtractedAt     time.Time        `json:"extracted_at"`
	ExtractionMode  string           `json:"extraction_mode"`
	Image           string           `json:"image,omitempty"`
	ImageName       string           `json:"image_name,omitempty"`
	ImageVersion    string           `json:"image_version,omitempty"`
	BaseImageDigest string           `json:"base_image_digest,omitempty"`
	BaseSBOMDigest  string           `json:"base_sbom_digest,omitempty"`
	LayerDigests    []string         `json:"layer_digests,omitempty"`
	Toolchains      []string         `json:"toolchains,omitempty"`
	ManualPackages  []string         `json:"manual_packages,omitempty"`
	Packages        []PackageEntry   `json:"packages,omitempty"`
	AptSources      []ArtifactDigest `json:"apt_sources,omitempty"`
	AptKeyrings     []ArtifactDigest `json:"apt_keyrings,omitempty"`
	Warnings        []string         `json:"warnings,omitempty"`
}

// ValidatePackageManifest enforces bounds, UTF-8/control safety, and Debian name/version regexes.
func ValidatePackageManifest(pm *PackageManifest) error {
	if pm == nil {
		return nil
	}
	if len(pm.Packages) > MaxPackagesInManifest {
		return fmt.Errorf("%w: package count %d exceeds %d", ErrInvalidManifest, len(pm.Packages), MaxPackagesInManifest)
	}
	if len(pm.ManualPackages) > MaxPackagesInManifest {
		return fmt.Errorf("%w: manual package count %d exceeds %d", ErrInvalidManifest, len(pm.ManualPackages), MaxPackagesInManifest)
	}
	if len(pm.AptSources) > MaxAptArtifacts || len(pm.AptKeyrings) > MaxAptArtifacts {
		return fmt.Errorf("%w: apt artifact count exceeds %d", ErrInvalidManifest, MaxAptArtifacts)
	}
	for i, p := range pm.Packages {
		if !ValidateDebianPackageName(p.Name) {
			return fmt.Errorf("%w: invalid package[%d] name %q", ErrInvalidManifest, i, p.Name)
		}
		if !ValidateDebianVersion(p.Version) {
			return fmt.Errorf("%w: invalid package[%d] version %q", ErrInvalidManifest, i, p.Version)
		}
		if p.Arch != "" && !debArchRe.MatchString(p.Arch) {
			return fmt.Errorf("%w: invalid package[%d] arch %q", ErrInvalidManifest, i, p.Arch)
		}
	}
	for i, m := range pm.ManualPackages {
		if !ValidateDebianPackageName(m) {
			return fmt.Errorf("%w: invalid manual package[%d] %q", ErrInvalidManifest, i, m)
		}
	}
	for _, list := range [][]ArtifactDigest{pm.AptSources, pm.AptKeyrings} {
		for _, a := range list {
			if !validSafeText(a.Name, MaxArtifactNameBytes) || !sha256HexRe.MatchString(a.SHA256) {
				return fmt.Errorf("%w: invalid apt artifact digest entry", ErrInvalidManifest)
			}
		}
	}
	if pm.BaseSBOMDigest != "" && !sha256HexRe.MatchString(pm.BaseSBOMDigest) {
		return fmt.Errorf("%w: invalid base_sbom_digest", ErrInvalidManifest)
	}
	for _, w := range pm.Warnings {
		if !validSafeText(w, 512) {
			return fmt.Errorf("%w: invalid package manifest warning", ErrInvalidManifest)
		}
	}
	encoded, err := json.Marshal(pm)
	if err != nil {
		return fmt.Errorf("%w: marshal package manifest: %w", ErrInvalidManifest, err)
	}
	if len(encoded) > MaxPackageManifestBytes {
		return fmt.Errorf("%w: package manifest %d bytes exceeds %d", ErrInvalidManifest, len(encoded), MaxPackageManifestBytes)
	}
	return nil
}

func validSafeText(s string, maxBytes int) bool {
	if s == "" || len(s) > maxBytes || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// ParseUntrustedDpkgStatus parses a bounded /var/lib/dpkg/status payload safely,
// treating input as hostile: invalid UTF-8, oversized lines, invalid package/version syntax,
// and conflicting duplicate stanzas never panic or over-allocate.
func ParseUntrustedDpkgStatus(raw []byte) (pkgs []PackageEntry, warnings []string) {
	seen := make(map[string]PackageEntry)
	r := bufio.NewReaderSize(bytes.NewReader(raw), 32*1024)

	var (
		curName, curVer, curArch, curStatus string
		truncated                           bool
		stanzaInvalid                       bool
		tooManyWarned                       bool
		invalidWarned                       bool
	)

	flush := func() {
		defer func() {
			curName, curVer, curArch, curStatus = "", "", "", ""
			stanzaInvalid = false
		}()
		if curName == "" {
			return
		}
		if stanzaInvalid || !ValidateDebianPackageName(curName) {
			if !invalidWarned {
				warnings = append(warnings, "ignored malformed dpkg stanza")
				invalidWarned = true
			}
			return
		}
		installed := strings.Contains(curStatus, "install ok installed")
		if !installed {
			delete(seen, curName)
			return
		}
		if !ValidateDebianVersion(curVer) {
			if !invalidWarned {
				warnings = append(warnings, fmt.Sprintf("ignored invalid version for package %s", curName))
				invalidWarned = true
			}
			return
		}
		if curArch != "" && !debArchRe.MatchString(curArch) {
			curArch = ""
		}
		if _, exists := seen[curName]; !exists && len(seen) >= MaxPackagesInManifest {
			if !tooManyWarned {
				warnings = append(warnings, fmt.Sprintf("package list truncated at %d entries", MaxPackagesInManifest))
				tooManyWarned = true
			}
			return
		}
		seen[curName] = PackageEntry{
			Name:    curName,
			Version: curVer,
			Arch:    curArch,
		}
	}

	for {
		line, isPrefix, err := readBoundedLine(r, MaxDpkgLineBytes)
		if isPrefix {
			truncated = true
			continue
		}
		if len(line) == 0 && err != nil {
			break
		}
		trimmed := strings.TrimRight(string(line), "\r\n")
		if strings.TrimSpace(trimmed) == "" {
			flush()
			if err != nil {
				break
			}
			continue
		}
		if trimmed[0] == ' ' || trimmed[0] == '\t' {
			// Continuation lines (Description, Conffiles, etc.): ignore safely.
			if err != nil {
				break
			}
			continue
		}
		if !utf8.ValidString(trimmed) {
			stanzaInvalid = true
			if err != nil {
				break
			}
			continue
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			if err != nil {
				break
			}
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "Package":
			if curName != "" && curName != val {
				stanzaInvalid = true
			}
			curName = val
		case "Version":
			curVer = val
		case "Architecture":
			curArch = val
		case "Status":
			curStatus = val
		}
		if err != nil {
			break
		}
	}
	flush()

	if truncated {
		warnings = append(warnings, "ignored oversized dpkg status lines > 64 KiB")
	}

	out := make([]PackageEntry, 0, len(seen))
	for _, p := range seen {
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b PackageEntry) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, warnings
}

// ParseUntrustedExtendedStates parses /var/lib/apt/extended_states into a set of
// auto-installed package names.
func ParseUntrustedExtendedStates(raw []byte) map[string]bool {
	autoSet := make(map[string]bool)
	r := bufio.NewReaderSize(bytes.NewReader(raw), 16*1024)

	var (
		curPkg string
		isAuto bool
	)
	flush := func() {
		if curPkg != "" && ValidateDebianPackageName(curPkg) {
			autoSet[curPkg] = isAuto
		}
		curPkg = ""
		isAuto = false
	}

	for {
		line, isPrefix, err := readBoundedLine(r, MaxDpkgLineBytes)
		if isPrefix {
			continue
		}
		if len(line) == 0 && err != nil {
			break
		}
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			flush()
			if err != nil {
				break
			}
			continue
		}
		if !utf8.ValidString(trimmed) {
			if err != nil {
				break
			}
			continue
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok {
			if err != nil {
				break
			}
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "Package":
			curPkg = val
		case "Auto-Installed":
			isAuto = val == "1"
		}
		if err != nil {
			break
		}
	}
	flush()
	return autoSet
}

func readBoundedLine(r *bufio.Reader, limit int) ([]byte, bool, error) {
	frag, isPrefix, err := r.ReadLine()
	if !isPrefix {
		return frag, false, err
	}
	var buf []byte
	buf = append(buf, frag...)
	for isPrefix {
		frag, isPrefix, err = r.ReadLine()
		if len(buf) < limit {
			take := limit - len(buf)
			if len(frag) < take {
				take = len(frag)
			}
			buf = append(buf, frag[:take]...)
		}
		if err != nil {
			return buf, len(buf) >= limit, err
		}
	}
	return buf, len(buf) >= limit, nil
}

// ComputeSBOMDigest returns a deterministic SHA-256 hex digest over sorted layer package tuples.
func ComputeSBOMDigest(names, versions, arches []string) string {
	type item struct {
		N string `json:"n"`
		V string `json:"v"`
		A string `json:"a,omitempty"`
	}
	items := make([]item, 0, len(names))
	for i := range names {
		var a, v string
		if i < len(versions) {
			v = versions[i]
		}
		if i < len(arches) {
			a = arches[i]
		}
		items = append(items, item{N: names[i], V: v, A: a})
	}
	slices.SortFunc(items, func(x, y item) int {
		if x.N != y.N {
			return strings.Compare(x.N, y.N)
		}
		if x.V != y.V {
			return strings.Compare(x.V, y.V)
		}
		return strings.Compare(x.A, y.A)
	})
	raw, _ := json.Marshal(items)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
