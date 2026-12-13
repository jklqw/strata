//go:build linux

package hooks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// ValidateSecretFile verifies secretsDir and secretRef exist with strict ownership and permissions (0600)
// without exposing any secret bytes in error messages.
func ValidateSecretFile(secretsDir, secretRef string) error {
	sec, err := LoadSecret(secretsDir, secretRef)
	if err != nil {
		return err
	}
	sec.Clear()
	return nil
}

// LoadSecret confines opening secretRef inside secretsDir via openat2 (RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS),
// verifies directory & regular file ownership match effective UID and file mode is 0600, and returns SecretBytes.
func LoadSecret(secretsDir, secretRef string) (SecretBytes, error) {
	rel, err := ResolveSecretRelPath(secretsDir, secretRef)
	if err != nil {
		return nil, err
	}

	cleanRoot := filepath.Clean(secretsDir)
	dirInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("%w: stat secrets_dir: %w", ErrInvalidSecretRef, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.Mode().IsDir() {
		return nil, fmt.Errorf("%w: secrets_dir must be a real non-symlink directory", ErrInvalidSecretRef)
	}

	dirFD, err := unix.Open(cleanRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("%w: open secrets_dir: %w", ErrInvalidSecretRef, err)
	}
	defer func() { _ = unix.Close(dirFD) }()

	var dirSt unix.Stat_t
	if err := unix.Fstat(dirFD, &dirSt); err != nil {
		return nil, fmt.Errorf("%w: fstat secrets_dir: %w", ErrInvalidSecretRef, err)
	}
	euid := os.Geteuid()
	if euid < 0 || int64(dirSt.Uid) != int64(euid) {
		return nil, fmt.Errorf("%w: secrets_dir uid %d must match daemon effective uid %d", ErrInvalidSecretRef, dirSt.Uid, euid)
	}
	if dirSt.Mode&0o022 != 0 {
		return nil, fmt.Errorf("%w: secrets_dir must not be group/world writable (mode %04o)", ErrInvalidSecretRef, dirSt.Mode&0o777)
	}

	fd, err := unix.Openat2(dirFD, rel, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.EXDEV) {
			return nil, fmt.Errorf("%w: symlink or path escape refused", ErrInvalidSecretRef)
		}
		return nil, fmt.Errorf("%w: open secret file: %w", ErrInvalidSecretRef, err)
	}
	f := os.NewFile(uintptr(fd), rel)
	defer func() { _ = f.Close() }()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("%w: stat secret file: %w", ErrInvalidSecretRef, err)
	}
	if !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: secret file must be a regular file", ErrInvalidSecretRef)
	}
	if perm := finfo.Mode().Perm(); perm != 0o600 {
		return nil, fmt.Errorf("%w: secret file permissions must be 0600 (got %04o)", ErrInvalidSecretRef, perm)
	}
	st, ok := finfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("%w: inspect secret file ownership failed", ErrInvalidSecretRef)
	}
	if euid < 0 || int64(st.Uid) != int64(euid) {
		return nil, fmt.Errorf("%w: secret file uid %d must match daemon effective uid %d", ErrInvalidSecretRef, st.Uid, euid)
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxSecretBytes+1))
	if err != nil {
		clear(raw)
		return nil, fmt.Errorf("%w: read secret file: %w", ErrInvalidSecretRef, err)
	}
	defer clear(raw)

	if len(raw) > MaxSecretBytes {
		return nil, fmt.Errorf("%w: secret exceeds maximum %d bytes", ErrInvalidSecretRef, MaxSecretBytes)
	}
	trimmed := bytes.TrimRight(raw, "\r\n")
	if len(trimmed) < MinSecretBytes {
		return nil, fmt.Errorf("%w: secret must be at least %d bytes", ErrInvalidSecretRef, MinSecretBytes)
	}

	out := make(SecretBytes, len(trimmed))
	copy(out, trimmed)
	return out, nil
}
