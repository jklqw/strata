//go:build linux

package oci

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// writeSandboxFileRooted atomically writes data to <sandboxDir>/<subDir>/<filename>
// strictly rooted with openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) so symlinks
// or traversal sequences inside a sandbox directory can never redirect host writes.
func writeSandboxFileRooted(sandboxDir, subDir, filename string, data []byte, mode uint32, uidBase uint32) (string, error) {
	cleanRoot := filepath.Clean(sandboxDir)
	if !filepath.IsAbs(cleanRoot) {
		return "", fmt.Errorf("sandbox dir must be absolute: %q", sandboxDir)
	}
	if err := validateSingleSegment(subDir); err != nil {
		return "", err
	}
	if err := validateSingleSegment(filename); err != nil {
		return "", err
	}

	rootFD, err := unix.Open(cleanRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open sandbox dir %s: %w", cleanRoot, err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	if mkErr := unix.Mkdirat(rootFD, subDir, 0o755); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
		return "", fmt.Errorf("mkdirat %s beneath %s: %w", subDir, cleanRoot, mkErr)
	}
	subFD, err := unix.Openat2(rootFD, subDir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return "", fmt.Errorf("openat2 %s beneath %s: %w", subDir, cleanRoot, err)
	}
	defer func() { _ = unix.Close(subFD) }()

	tmpName := "." + filename + ".tmp"
	_ = unix.Unlinkat(subFD, tmpName, 0)
	fFD, err := unix.Openat2(subFD, tmpName, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    uint64(mode),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return "", fmt.Errorf("openat2 temp %s/%s: %w", subDir, tmpName, err)
	}

	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = unix.Unlinkat(subFD, tmpName, 0)
		}
	}()

	written := 0
	for written < len(data) {
		n, wErr := unix.Write(fFD, data[written:])
		if wErr != nil {
			_ = unix.Close(fFD)
			return "", fmt.Errorf("write %s/%s: %w", subDir, filename, wErr)
		}
		written += n
	}
	if err := unix.Fchmod(fFD, mode); err != nil {
		_ = unix.Close(fFD)
		return "", fmt.Errorf("fchmod %s/%s: %w", subDir, filename, err)
	}
	if os.Geteuid() == 0 && uidBase > 0 {
		uid := int(uidBase)
		if err := unix.Fchown(fFD, uid, uid); err != nil {
			_ = unix.Close(fFD)
			return "", fmt.Errorf("fchown %s/%s to %d: %w", subDir, filename, uid, err)
		}
	}
	_ = unix.Close(fFD)

	if err := unix.Renameat(subFD, tmpName, subFD, filename); err != nil {
		return "", fmt.Errorf("renameat %s/%s: %w", subDir, filename, err)
	}
	cleanupTmp = false
	return filepath.Join(cleanRoot, subDir, filename), nil
}

func validateSingleSegment(seg string) error {
	if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\\x00") {
		return fmt.Errorf("unsafe path segment %q", seg)
	}
	return nil
}
