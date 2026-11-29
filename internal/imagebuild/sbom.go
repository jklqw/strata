package imagebuild

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jklqw/strata/internal/layers"
)

// ExtractDpkgSBOM produces a deterministic dpkg-query SBOM for an unpacked Debian/Ubuntu rootfs.
// It prefers `dpkg-query --admindir=<rootfs>/var/lib/dpkg -W` and falls back cleanly to parsing
// <rootfs>/var/lib/dpkg/status if dpkg-query is unavailable on the build host.
func ExtractDpkgSBOM(ctx context.Context, rootfsDir string) (layers.SBOM, error) {
	adminDir := filepath.Join(rootfsDir, "var", "lib", "dpkg")
	if _, err := os.Stat(filepath.Join(adminDir, "status")); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return layers.SBOM{Format: "dpkg-query"}, nil
		}
		return layers.SBOM{}, fmt.Errorf("stat dpkg status: %w", err)
	}

	if dpkgQuery, err := exec.LookPath("dpkg-query"); err == nil {
		cmd := exec.CommandContext(ctx, dpkgQuery, "--admindir="+adminDir, "-W", "-f=${Package}\t${Version}\t${Architecture}\n") // #nosec G204 -- fixed dpkg-query binary + cleaned adminDir
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			pkgs := parseDpkgQueryLines(string(out))
			return layers.SBOM{Format: "dpkg-query", Packages: pkgs}, nil
		}
	}

	raw, err := os.ReadFile(filepath.Join(adminDir, "status")) // #nosec G304 -- reading staged rootfs dpkg status
	if err != nil {
		return layers.SBOM{}, fmt.Errorf("read dpkg status fallback: %w", err)
	}
	pkgs := ParseDpkgStatus(string(raw))
	return layers.SBOM{Format: "dpkg-query", Packages: pkgs}, nil
}

func parseDpkgQueryLines(raw string) []layers.Package {
	var pkgs []layers.Package
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		pkg := layers.Package{
			Name:    strings.TrimSpace(parts[0]),
			Version: strings.TrimSpace(parts[1]),
		}
		if len(parts) >= 3 {
			pkg.Arch = strings.TrimSpace(parts[2])
		}
		if pkg.Name != "" && pkg.Version != "" {
			pkgs = append(pkgs, pkg)
		}
	}
	sortPackages(pkgs)
	return pkgs
}

// ParseDpkgStatus parses raw Debian dpkg/status stanzas for installed packages.
func ParseDpkgStatus(raw string) []layers.Package {
	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 32*1024), 4*1024*1024)

	var pkgs []layers.Package
	var cur layers.Package
	var installed bool

	flush := func() {
		if installed && cur.Name != "" && cur.Version != "" {
			pkgs = append(pkgs, cur)
		}
		cur = layers.Package{}
		installed = false
	}

	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "Package":
			cur.Name = val
		case "Version":
			cur.Version = val
		case "Architecture":
			cur.Arch = val
		case "Status":
			installed = strings.Contains(val, "install ok installed")
		}
	}
	flush()
	sortPackages(pkgs)
	return pkgs
}

func sortPackages(pkgs []layers.Package) {
	slices.SortFunc(pkgs, func(a, b layers.Package) int {
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if c := strings.Compare(a.Arch, b.Arch); c != 0 {
			return c
		}
		return strings.Compare(a.Version, b.Version)
	})
}
