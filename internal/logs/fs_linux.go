//go:build linux

package logs

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func openDirRootNoSymlinks(absDir string) (*os.File, error) {
	fd, err := unix.Openat2(unix.AT_FDCWD, absDir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, fmt.Errorf("openat2 dir %s: %w", absDir, err)
	}
	return os.NewFile(uintptr(fd), absDir), nil // #nosec G115 -- valid non-negative FD checked on err==nil
}

func openBeneath(dir *os.File, rel string, flags int, mode uint64) (*os.File, error) {
	if flags < 0 {
		return nil, os.ErrInvalid
	}
	fd, err := unix.Openat2(int(dir.Fd()), rel, &unix.OpenHow{ // #nosec G115 -- valid open FD
		Flags:   uint64(flags) | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK, // #nosec G115 -- validated non-negative flags
		Mode:    mode,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), rel), nil // #nosec G115 -- valid non-negative FD
}

func renameBeneath(dir *os.File, oldRel, newRel string) error {
	return unix.Renameat2(int(dir.Fd()), oldRel, int(dir.Fd()), newRel, 0) // #nosec G115 -- valid open FD
}

func unlinkBeneath(dir *os.File, rel string) error {
	return unix.Unlinkat(int(dir.Fd()), rel, 0) // #nosec G115 -- valid open FD
}

func ftruncateFile(f *os.File, length int64) error {
	return syscall.Ftruncate(int(f.Fd()), length) // #nosec G115 -- valid open FD
}
