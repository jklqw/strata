//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func ensureLayout(sandboxesDir, sandboxID string, uidBase, containerUID uint32) error {
	return ensureLayoutWithMode(sandboxesDir, sandboxID, uidBase, containerUID, true)
}

func ensureColdLayout(sandboxesDir, sandboxID string) error {
	return ensureLayoutWithMode(sandboxesDir, sandboxID, 0, 0, false)
}

// ensureLayoutWithMode creates the per-sandbox directory tree safely using openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)
// and sets ownership on upper/, work/ (uid_base:uid_base) and home/ (uid_base+uid:uid_base+uid).
// Ancestor directories (sandboxesDir and sandboxes/<id>) use mode 0711 so child userns uid_base
// can traverse to rootfs when crun marks it MS_PRIVATE without listing peer sandboxes.
func ensureLayoutWithMode(sandboxesDir, sandboxID string, uidBase, containerUID uint32, includeWarmDirs bool) error {
	cleanRoot := filepath.Clean(sandboxesDir)
	if !filepath.IsAbs(cleanRoot) {
		return fmt.Errorf("%w: sandboxes dir must be absolute (%q)", ErrInvalidSpec, sandboxesDir)
	}
	if err := ValidateID(sandboxID); err != nil {
		return err
	}
	if err := os.MkdirAll(cleanRoot, 0o711); err != nil { // #nosec G301 -- 0711 allows mapped userns UID traversal to rootfs without directory listing
		return fmt.Errorf("create sandboxes dir: %w", err)
	}
	if os.Geteuid() == 0 {
		_ = os.Chmod(cleanRoot, 0o711) // #nosec G302 -- required for userns uid_base rootfs MS_PRIVATE traversal (S025)
	}

	rootFD, err := unix.Open(cleanRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open sandboxes dir: %w", err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	if mkErr := unix.Mkdirat(rootFD, sandboxID, 0o711); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
		return fmt.Errorf("mkdirat sandbox %s: %w", sandboxID, mkErr)
	}
	sbFD, err := unix.Openat2(rootFD, sandboxID, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return fmt.Errorf("openat2 sandbox dir %s: %w", sandboxID, err)
	}
	defer func() { _ = unix.Close(sbFD) }()

	if os.Geteuid() == 0 {
		_ = unix.Fchmod(sbFD, 0o711)
	}

	type subSpec struct {
		name  string
		mode  uint32
		owner int
	}
	homeOwner := -1
	upperOwner := -1
	if os.Geteuid() == 0 && uidBase > 0 {
		upperOwner = int(uidBase)
		homeOwner = int(uidBase + containerUID)
	}

	subs := []subSpec{
		{name: "upper", mode: 0o755, owner: upperOwner},
		{name: "work", mode: 0o755, owner: upperOwner},
		{name: "home", mode: 0o750, owner: homeOwner},
		{name: "rootfs", mode: 0o755, owner: -1},
		{name: "idmap", mode: 0o755, owner: -1},
		{name: "bundle", mode: 0o755, owner: -1},
		{name: "etc", mode: 0o755, owner: -1},
		{name: "logs", mode: 0o700, owner: -1},
	}

	for _, s := range subs {
		if mkErr := unix.Mkdirat(sbFD, s.name, s.mode); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return fmt.Errorf("mkdirat %s/%s: %w", sandboxID, s.name, mkErr)
		}
		subFD, openErr := unix.Openat2(sbFD, s.name, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if openErr != nil {
			return fmt.Errorf("openat2 %s/%s: %w", sandboxID, s.name, openErr)
		}
		if err := unix.Fchmod(subFD, s.mode); err != nil {
			_ = unix.Close(subFD)
			return fmt.Errorf("fchmod %s/%s: %w", sandboxID, s.name, err)
		}
		if s.owner >= 0 {
			if err := unix.Fchown(subFD, s.owner, s.owner); err != nil {
				_ = unix.Close(subFD)
				return fmt.Errorf("fchown %s/%s to %d: %w", sandboxID, s.name, s.owner, err)
			}
		}
		_ = unix.Close(subFD)
	}

	return nil
}

// writeFileBeneath atomically writes data to filename beneath sandboxesDir/sandboxID
// using openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS) and renameat.
func writeFileBeneath(sandboxesDir, sandboxID, filename string, data []byte, mode uint32) error {
	if err := ValidateID(sandboxID); err != nil {
		return err
	}
	if filename == "" || strings.ContainsAny(filename, "/\\\x00") || filename == "." || filename == ".." {
		return fmt.Errorf("%w: unsafe filename %q", ErrInvalidSpec, filename)
	}

	rootFD, err := unix.Open(filepath.Clean(sandboxesDir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(rootFD) }()

	sbFD, err := unix.Openat2(rootFD, sandboxID, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(sbFD) }()

	tmpName := "." + filename + ".tmp"
	_ = unix.Unlinkat(sbFD, tmpName, 0)

	tmpFD, err := unix.Openat2(sbFD, tmpName, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    uint64(mode),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return fmt.Errorf("openat2 temp %s: %w", tmpName, err)
	}
	f := os.NewFile(uintptr(tmpFD), tmpName)
	_, writeErr := f.Write(data)
	chmodErr := f.Chmod(os.FileMode(mode))
	closeErr := f.Close()
	if writeErr != nil {
		_ = unix.Unlinkat(sbFD, tmpName, 0)
		return fmt.Errorf("write %s: %w", tmpName, writeErr)
	}
	if chmodErr != nil {
		_ = unix.Unlinkat(sbFD, tmpName, 0)
		return chmodErr
	}
	if closeErr != nil {
		_ = unix.Unlinkat(sbFD, tmpName, 0)
		return closeErr
	}

	if err := unix.Renameat(sbFD, tmpName, sbFD, filename); err != nil {
		_ = unix.Unlinkat(sbFD, tmpName, 0)
		return fmt.Errorf("rename %s -> %s: %w", tmpName, filename, err)
	}
	return nil
}

// removeSandboxDir safely verifies sandboxes/<id> via openat2 without following symlinks and purges it.
func removeSandboxDir(sandboxesDir, sandboxID string) error {
	if err := ValidateID(sandboxID); err != nil {
		return err
	}
	cleanRoot := filepath.Clean(sandboxesDir)
	rootFD, err := unix.Open(cleanRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer func() { _ = unix.Close(rootFD) }()

	sbFD, err := unix.Openat2(rootFD, sandboxID, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("verify sandbox dir before purge: %w", err)
	}
	if err := removeDirContentsFD(sbFD); err != nil {
		_ = unix.Close(sbFD)
		return fmt.Errorf("purge sandbox contents %s: %w", sandboxID, err)
	}
	_ = unix.Close(sbFD)
	if err := unix.Unlinkat(rootFD, sandboxID, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("rmdir sandbox %s: %w", sandboxID, err)
	}
	return nil
}

func removeDirContentsFD(dirFD int) error {
	_ = unix.Fchmod(dirFD, 0o755)
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(dupFD), ".")
	entries, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return err
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() {
			subFD, openErr := unix.Openat2(dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if openErr != nil {
				if errors.Is(openErr, unix.ENOENT) {
					continue
				}
				return openErr
			}
			recErr := removeDirContentsFD(subFD)
			_ = unix.Close(subFD)
			if recErr != nil {
				return recErr
			}
			if err := unix.Unlinkat(dirFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
				return err
			}
			continue
		}
		if err := unix.Unlinkat(dirFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}
