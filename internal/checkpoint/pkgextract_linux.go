//go:build linux

package checkpoint

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/manifest"
)

const (
	maxDpkgStatusReadBytes    int64 = 16 * 1024 * 1024
	maxExtendedStatesReadByte int64 = 4 * 1024 * 1024
	maxAptArtifactBytes       int64 = 8 * 1024 * 1024
)

func extractPackageStateOS(sbDir, baseDiffDir string, baseSBOMSet map[string]struct{}, pm *manifest.PackageManifest) error {
	upperFD := -1
	if sbDir != "" {
		upperPath := filepath.Join(sbDir, "upper")
		if fd, err := unix.Open(upperPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
			upperFD = fd
			defer func() { _ = unix.Close(upperFD) }()
		}
	}
	baseFD := -1
	if baseDiffDir != "" {
		if fd, err := unix.Open(baseDiffDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
			baseFD = fd
			defer func() { _ = unix.Close(baseFD) }()
		}
	}
	if upperFD < 0 && baseFD < 0 {
		return nil
	}

	if statusRaw, ok, err := readOverlayMergedFile(upperFD, baseFD, "var/lib/dpkg/status", maxDpkgStatusReadBytes); err != nil {
		return err
	} else if ok {
		pkgs, warns := manifest.ParseUntrustedDpkgStatus(statusRaw)
		extRaw, _, _ := readOverlayMergedFile(upperFD, baseFD, "var/lib/apt/extended_states", maxExtendedStatesReadByte)
		pkgs, manual := buildFinalPackageEntries(pkgs, extRaw, baseSBOMSet)
		pm.Packages = pkgs
		pm.ManualPackages = manual
		for _, w := range warns {
			pm.Warnings = append(pm.Warnings, sanitizeWarning(w))
		}
	}

	var sources []manifest.ArtifactDigest
	if srcMain, ok, err := hashOverlayMergedFile(upperFD, baseFD, "etc/apt/sources.list", maxAptArtifactBytes); err == nil && ok {
		sources = append(sources, srcMain)
	}
	for _, dir := range []string{"etc/apt/sources.list.d"} {
		if items, err := hashOverlayMergedDir(upperFD, baseFD, dir, manifest.MaxAptArtifacts-len(sources), maxAptArtifactBytes); err == nil {
			sources = append(sources, items...)
		}
	}
	slices.SortFunc(sources, func(a, b manifest.ArtifactDigest) int {
		return strings.Compare(a.Name, b.Name)
	})
	pm.AptSources = sources

	var keyrings []manifest.ArtifactDigest
	if krMain, ok, err := hashOverlayMergedFile(upperFD, baseFD, "etc/apt/trusted.gpg", maxAptArtifactBytes); err == nil && ok {
		keyrings = append(keyrings, krMain)
	}
	for _, dir := range []string{"etc/apt/trusted.gpg.d", "etc/apt/keyrings", "usr/share/keyrings"} {
		if len(keyrings) >= manifest.MaxAptArtifacts {
			break
		}
		if items, err := hashOverlayMergedDir(upperFD, baseFD, dir, manifest.MaxAptArtifacts-len(keyrings), maxAptArtifactBytes); err == nil {
			keyrings = append(keyrings, items...)
		}
	}
	slices.SortFunc(keyrings, func(a, b manifest.ArtifactDigest) int {
		return strings.Compare(a.Name, b.Name)
	})
	pm.AptKeyrings = keyrings
	return nil
}

func readOverlayMergedFile(upperFD, baseFD int, relPath string, maxBytes int64) ([]byte, bool, error) {
	if upperFD >= 0 {
		fd, supressedBase, err := openInRootCheckOverlay(upperFD, relPath)
		if err != nil {
			return nil, false, err
		}
		if fd >= 0 {
			defer func() { _ = unix.Close(fd) }()
			raw, rErr := readRegularFD(fd, maxBytes)
			return raw, rErr == nil, rErr
		}
		if supressedBase {
			return nil, false, nil
		}
	}
	if baseFD >= 0 {
		fd, _, err := openInRootCheckOverlay(baseFD, relPath)
		if err != nil {
			return nil, false, err
		}
		if fd >= 0 {
			defer func() { _ = unix.Close(fd) }()
			raw, rErr := readRegularFD(fd, maxBytes)
			return raw, rErr == nil, rErr
		}
	}
	return nil, false, nil
}

func hashOverlayMergedFile(upperFD, baseFD int, relPath string, maxBytes int64) (manifest.ArtifactDigest, bool, error) {
	if upperFD >= 0 {
		fd, suppressed, err := openInRootCheckOverlay(upperFD, relPath)
		if err != nil {
			return manifest.ArtifactDigest{}, false, err
		}
		if fd >= 0 {
			defer func() { _ = unix.Close(fd) }()
			sum, sErr := hashRegularFD(fd, maxBytes)
			if sErr != nil {
				return manifest.ArtifactDigest{}, false, sErr
			}
			return manifest.ArtifactDigest{Name: relPath, SHA256: sum}, true, nil
		}
		if suppressed {
			return manifest.ArtifactDigest{}, false, nil
		}
	}
	if baseFD >= 0 {
		fd, _, err := openInRootCheckOverlay(baseFD, relPath)
		if err != nil {
			return manifest.ArtifactDigest{}, false, err
		}
		if fd >= 0 {
			defer func() { _ = unix.Close(fd) }()
			sum, sErr := hashRegularFD(fd, maxBytes)
			if sErr != nil {
				return manifest.ArtifactDigest{}, false, sErr
			}
			return manifest.ArtifactDigest{Name: relPath, SHA256: sum}, true, nil
		}
	}
	return manifest.ArtifactDigest{}, false, nil
}

func hashOverlayMergedDir(upperFD, baseFD int, dirRel string, limit int, maxBytes int64) ([]manifest.ArtifactDigest, error) {
	if limit <= 0 {
		return nil, nil
	}
	type dirEntryState struct {
		fd       int
		deleted  bool
		fromBase bool
	}
	seen := make(map[string]dirEntryState)
	suppressBase := false

	if upperFD >= 0 {
		uDirFD, opaque, suppressed, err := openDirInOverlay(upperFD, dirRel)
		if err != nil {
			return nil, err
		}
		suppressBase = opaque || suppressed
		if uDirFD >= 0 {
			names, nErr := readDirNamesSorted(uDirFD)
			if nErr == nil {
				for _, name := range names {
					if name == "." || name == ".." || len(name) > manifest.MaxArtifactNameBytes || !utf8.ValidString(name) {
						continue
					}
					var st unix.Stat_t
					if fErr := unix.Fstatat(uDirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); fErr != nil {
						continue
					}
					switch st.Mode & unix.S_IFMT {
					case unix.S_IFCHR:
						if unix.Major(st.Rdev) == 0 && unix.Minor(st.Rdev) == 0 {
							seen[name] = dirEntryState{deleted: true}
						}
					case unix.S_IFREG:
						seen[name] = dirEntryState{fd: uDirFD}
					default:
						// Symlinks/dirs shadowed out cleanly: suppress base entry of same name.
						seen[name] = dirEntryState{deleted: true}
					}
				}
			}
			defer func() { _ = unix.Close(uDirFD) }()
		}
	}

	var bDirFD = -1
	if !suppressBase && baseFD >= 0 {
		fd, _, _, err := openDirInOverlay(baseFD, dirRel)
		if err != nil {
			return nil, err
		}
		if fd >= 0 {
			bDirFD = fd
			defer func() { _ = unix.Close(bDirFD) }()
			names, nErr := readDirNamesSorted(bDirFD)
			if nErr == nil {
				for _, name := range names {
					if _, exists := seen[name]; exists {
						continue
					}
					if name == "." || name == ".." || len(name) > manifest.MaxArtifactNameBytes || !utf8.ValidString(name) {
						continue
					}
					var st unix.Stat_t
					if fErr := unix.Fstatat(bDirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); fErr != nil {
						continue
					}
					if (st.Mode & unix.S_IFMT) == unix.S_IFREG {
						seen[name] = dirEntryState{fd: bDirFD, fromBase: true}
					}
				}
			}
		}
	}

	names := make([]string, 0, len(seen))
	for name, st := range seen {
		if !st.deleted {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	var out []manifest.ArtifactDigest
	for _, name := range names {
		if len(out) >= limit {
			break
		}
		rel := dirRel + "/" + name
		if len(rel) > manifest.MaxArtifactNameBytes {
			continue
		}
		st := seen[name]
		fFD, err := unix.Openat2(st.fd, name, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_NOCTTY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			continue
		}
		sum, hErr := hashRegularFD(fFD, maxBytes)
		_ = unix.Close(fFD)
		if hErr != nil {
			continue
		}
		out = append(out, manifest.ArtifactDigest{Name: rel, SHA256: sum})
	}
	return out, nil
}

// openInRootCheckOverlay traverses components one by one beneath rootFD using openat2
// (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS), detecting OverlayFS 0/0 whiteouts and
// trusted.overlay.opaque directories so shadowed/deleted base files are never read.
func openInRootCheckOverlay(rootFD int, relPath string) (fileFD int, suppressBase bool, err error) {
	parts := strings.Split(strings.TrimPrefix(relPath, "/"), "/")
	if len(parts) == 0 {
		return -1, false, nil
	}
	curFD := rootFD
	mustCloseCur := false
	defer func() {
		if mustCloseCur && curFD >= 0 {
			_ = unix.Close(curFD)
		}
	}()

	for i, part := range parts {
		var st unix.Stat_t
		if fErr := unix.Fstatat(curFD, part, &st, unix.AT_SYMLINK_NOFOLLOW); fErr != nil {
			if errors.Is(fErr, unix.ENOENT) || errors.Is(fErr, unix.ENOTDIR) {
				return -1, suppressBase, nil
			}
			return -1, false, nil
		}
		if (st.Mode&unix.S_IFMT) == unix.S_IFCHR && unix.Major(st.Rdev) == 0 && unix.Minor(st.Rdev) == 0 {
			return -1, true, nil
		}
		isLeaf := i == len(parts)-1
		if isLeaf {
			if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
				return -1, true, nil
			}
			fd, oErr := unix.Openat2(curFD, part, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_NOCTTY | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if oErr != nil {
				return -1, false, nil
			}
			var fst unix.Stat_t
			if fErr := unix.Fstat(fd, &fst); fErr != nil || (fst.Mode&unix.S_IFMT) != unix.S_IFREG {
				_ = unix.Close(fd)
				return -1, true, nil
			}
			return fd, false, nil
		}

		if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
			return -1, true, nil
		}
		nextFD, oErr := unix.Openat2(curFD, part, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if oErr != nil {
			return -1, false, nil
		}
		if isOpaqueDirFD(nextFD) {
			suppressBase = true
		}
		if mustCloseCur {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		mustCloseCur = true
	}
	return -1, suppressBase, nil
}

func openDirInOverlay(rootFD int, relDir string) (dirFD int, opaque bool, suppressed bool, err error) {
	parts := strings.Split(strings.TrimPrefix(relDir, "/"), "/")
	curFD := rootFD
	mustCloseCur := false
	defer func() {
		if mustCloseCur && curFD >= 0 && curFD != dirFD {
			_ = unix.Close(curFD)
		}
	}()

	for _, part := range parts {
		var st unix.Stat_t
		if fErr := unix.Fstatat(curFD, part, &st, unix.AT_SYMLINK_NOFOLLOW); fErr != nil {
			return -1, opaque, suppressed, nil
		}
		if (st.Mode&unix.S_IFMT) == unix.S_IFCHR && unix.Major(st.Rdev) == 0 && unix.Minor(st.Rdev) == 0 {
			return -1, opaque, true, nil
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
			return -1, opaque, true, nil
		}
		nextFD, oErr := unix.Openat2(curFD, part, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if oErr != nil {
			return -1, opaque, suppressed, nil
		}
		if isOpaqueDirFD(nextFD) {
			opaque = true
		}
		if mustCloseCur {
			_ = unix.Close(curFD)
		}
		curFD = nextFD
		mustCloseCur = true
	}
	mustCloseCur = false
	return curFD, opaque, suppressed, nil
}

func isOpaqueDirFD(fd int) bool {
	var buf [4]byte
	n, err := unix.Fgetxattr(fd, "trusted.overlay.opaque", buf[:])
	return err == nil && n == 1 && buf[0] == 'y'
}

func readRegularFD(fd int, maxBytes int64) ([]byte, error) {
	dupFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	df := os.NewFile(uintptr(dupFD), "reg-dup")
	defer func() { _ = df.Close() }()
	data, err := io.ReadAll(io.LimitReader(df, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return data[:maxBytes], nil
	}
	return data, nil
}

func hashRegularFD(fd int, maxBytes int64) (string, error) {
	dupFD, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	df := os.NewFile(uintptr(dupFD), "hash-dup")
	defer func() { _ = df.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(df, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("artifact exceeds %d byte cap", maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func readDirNamesSorted(dirFD int) ([]string, error) {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), "dir")
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	return names, nil
}
