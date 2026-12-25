//go:build unix

package keys

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func readStrictMasterKeyFile(path string) ([]byte, error) {
	linfo, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidKeyFile, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: master key file must not be a symlink", ErrInvalidKeyFile)
	}
	if !linfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: master key path must be a regular file", ErrInvalidKeyFile)
	}

	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open master key file: %w", ErrInvalidKeyFile, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat master key file: %w", ErrInvalidKeyFile, err)
	}
	if !os.SameFile(linfo, finfo) {
		return nil, fmt.Errorf("%w: master key file changed during open", ErrInvalidKeyFile)
	}
	if !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: master key path must be a regular file", ErrInvalidKeyFile)
	}

	perm := finfo.Mode().Perm()
	if perm != 0o600 {
		return nil, fmt.Errorf("%w: master key file permissions must be 0600 (got %04o)", ErrInvalidKeyFile, perm)
	}

	st, ok := finfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("%w: unable to inspect file ownership", ErrInvalidKeyFile)
	}
	euid := os.Geteuid()
	if euid < 0 || int64(st.Uid) != int64(euid) {
		return nil, fmt.Errorf("%w: master key file uid %d must match daemon effective uid %d", ErrInvalidKeyFile, st.Uid, euid)
	}

	raw, err := io.ReadAll(io.LimitReader(f, KeySize+1))
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("%w: read master key file: %w", ErrInvalidKeyFile, err)
	}
	return raw, nil
}
