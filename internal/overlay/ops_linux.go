//go:build linux

package overlay

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type linuxMountOps struct{}

func defaultMountOps() MountOps {
	return &linuxMountOps{}
}

func (o *linuxMountOps) EnsureLayout(sandboxDir string) (LayoutPaths, error) {
	upper, err := o.EnsureDirBeneath(sandboxDir, "upper", 0o755)
	if err != nil {
		return LayoutPaths{}, err
	}
	work, err := o.EnsureDirBeneath(sandboxDir, "work", 0o755)
	if err != nil {
		return LayoutPaths{}, err
	}
	rootfs, err := o.EnsureDirBeneath(sandboxDir, "rootfs", 0o755)
	if err != nil {
		return LayoutPaths{}, err
	}
	idmapDir, err := o.EnsureDirBeneath(sandboxDir, "idmap", 0o755)
	if err != nil {
		return LayoutPaths{}, err
	}
	return LayoutPaths{
		UpperDir: upper,
		WorkDir:  work,
		Rootfs:   rootfs,
		IDMapDir: idmapDir,
	}, nil
}

// EnsureDirBeneath creates and opens each directory component under rootDir using
// openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) so symlinks or .. escapes cannot hijack mounts.
func (o *linuxMountOps) EnsureDirBeneath(rootDir, rel string, mode uint32) (string, error) {
	cleanRoot := filepath.Clean(rootDir)
	if !filepath.IsAbs(cleanRoot) {
		return "", fmt.Errorf("%w: root dir must be absolute (%q)", ErrInvalidSpec, rootDir)
	}
	parts, err := splitSafeRel(rel)
	if err != nil {
		return "", err
	}

	curFD, err := unix.Open(cleanRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open sandbox root %s: %w", cleanRoot, err)
	}
	defer func() { _ = unix.Close(curFD) }()

	for _, seg := range parts {
		if mkErr := unix.Mkdirat(curFD, seg, mode); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return "", fmt.Errorf("mkdirat %s under %s: %w", seg, cleanRoot, mkErr)
		}
		nextFD, openErr := unix.Openat2(curFD, seg, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if openErr != nil {
			return "", fmt.Errorf("openat2 %s beneath %s: %w", seg, cleanRoot, openErr)
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}

	return filepath.Join(append([]string{cleanRoot}, parts...)...), nil
}

// RemoveDirBeneath removes an empty directory beneath rootDir safely after verifying via openat2
// that no symlink traversal occurred.
func (o *linuxMountOps) RemoveDirBeneath(rootDir, rel string) error {
	cleanRoot := filepath.Clean(rootDir)
	parts, err := splitSafeRel(rel)
	if err != nil {
		return err
	}
	curFD, err := unix.Open(cleanRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(curFD) }()

	for _, seg := range parts[:len(parts)-1] {
		nextFD, openErr := unix.Openat2(curFD, seg, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if openErr != nil {
			if errors.Is(openErr, unix.ENOENT) {
				return nil
			}
			return openErr
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}
	last := parts[len(parts)-1]
	if err := unix.Unlinkat(curFD, last, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

func (o *linuxMountOps) MountIDMapBind(ctx context.Context, sourceDir, targetDir string, uidBase uint32) error {
	cleanSrc := filepath.Clean(sourceDir)
	cleanDst := filepath.Clean(targetDir)
	if err := verifyDirNoSymlinkLeaf(cleanSrc); err != nil {
		return fmt.Errorf("verify idmap source %s: %w", cleanSrc, err)
	}
	if err := verifyDirNoSymlinkLeaf(cleanDst); err != nil {
		return fmt.Errorf("verify idmap target %s: %w", cleanDst, err)
	}

	idmapOpt := fmt.Sprintf("X-mount.idmap=0:%d:65536", uidBase)
	// Argument vector only — never invoke a shell.
	// #nosec G204 -- constant binary with validated absolute paths and formatted uint32 mapping
	cmd := exec.CommandContext(ctx, "mount", "--bind", "-o", idmapOpt, cleanSrc, cleanDst)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("mount --bind -o %s %s %s: %w: %s", idmapOpt, cleanSrc, cleanDst, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (o *linuxMountOps) MountOverlay(mergedDir, opts string) error {
	cleanMerged := filepath.Clean(mergedDir)
	if err := verifyDirNoSymlinkLeaf(cleanMerged); err != nil {
		return fmt.Errorf("verify overlay target %s: %w", cleanMerged, err)
	}
	if err := unix.Mount("overlay", cleanMerged, "overlay", 0, opts); err != nil {
		return fmt.Errorf("mount(overlay, %s): %w", cleanMerged, err)
	}
	return nil
}

func (o *linuxMountOps) Unmount(targetDir string, retryBusy bool) error {
	clean := filepath.Clean(targetDir)
	attempts := 1
	if retryBusy {
		attempts = 10
	}
	var lastErr error
	for i := 0; i < attempts; i++ {
		err := unix.Unmount(clean, 0)
		if err == nil || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
			return nil
		}
		lastErr = err
		if !errors.Is(err, unix.EBUSY) {
			return err
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Lazy-safe fallback (MNT_DETACH) when a reference temporarily pins the mount.
	if err := unix.Unmount(clean, unix.MNT_DETACH); err == nil || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
		return nil
	} else {
		return fmt.Errorf("%w (%s): normal=%w, detach=%w", ErrUnmountBusy, clean, lastErr, err)
	}
}

func (o *linuxMountOps) ReadMountInfo() ([]MountInfoEntry, error) {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	return ParseMountInfo(string(raw)), nil
}

func splitSafeRel(rel string) ([]string, error) {
	if strings.TrimSpace(rel) == "" || strings.Contains(rel, "\x00") {
		return nil, fmt.Errorf("%w: empty or null relative path", ErrInvalidSpec)
	}
	if filepath.IsAbs(rel) {
		return nil, fmt.Errorf("%w: path %q must be relative", ErrInvalidSpec, rel)
	}
	parts := strings.Split(filepath.Clean(rel), string(filepath.Separator))
	for _, p := range parts {
		if p == "" || p == "." || p == ".." {
			return nil, fmt.Errorf("%w: unsafe path segment in %q", ErrInvalidSpec, rel)
		}
	}
	return parts, nil
}

func verifyDirNoSymlinkLeaf(dir string) error {
	parent := filepath.Dir(dir)
	base := filepath.Base(dir)
	if !filepath.IsAbs(dir) || base == "" || base == "." || base == ".." {
		return fmt.Errorf("%w: unsafe directory path %q", ErrInvalidSpec, dir)
	}
	pfd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(pfd) }()

	fd, err := unix.Openat2(pfd, base, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return err
	}
	_ = unix.Close(fd)
	return nil
}
