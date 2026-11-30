//go:build linux

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

type fileMeta struct {
	exists bool
	mode   uint32
	uid    int
	gid    int
	data   []byte
}

func openDirRooted(parentFD int, name string, createMode uint32) (int, error) {
	if err := validateSegment(name); err != nil {
		return -1, err
	}
	if createMode != 0 {
		if err := unix.Mkdirat(parentFD, name, createMode); err != nil && !errors.Is(err, unix.EEXIST) {
			return -1, fmt.Errorf("mkdirat %s: %w", name, err)
		}
	}
	fd, err := unix.Openat2(parentFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, fmt.Errorf("openat2 dir %s: %w", name, err)
	}
	return fd, nil
}

func openRootDir(path string) (int, error) {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return -1, fmt.Errorf("root dir must be absolute: %q", path)
	}
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open dir %s: %w", clean, err)
	}
	return fd, nil
}

func readFileMetaAt(dirFD int, name string) (fileMeta, error) {
	if err := validateSegment(name); err != nil {
		return fileMeta{}, err
	}
	fd, err := unix.Openat2(dirFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fileMeta{exists: false}, nil
		}
		return fileMeta{}, fmt.Errorf("openat2 %s: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return fileMeta{}, fmt.Errorf("fstat %s: %w", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fileMeta{}, fmt.Errorf("%s is not a regular file", name)
	}
	if st.Size > 8*1024*1024 {
		return fileMeta{}, fmt.Errorf("%s exceeds 8 MiB safety limit", name)
	}
	data, err := io.ReadAll(io.LimitReader(f, 8*1024*1024))
	if err != nil {
		return fileMeta{}, fmt.Errorf("read %s: %w", name, err)
	}
	return fileMeta{
		exists: true,
		mode:   st.Mode & 0o777,
		uid:    int(st.Uid),
		gid:    int(st.Gid),
		data:   data,
	}, nil
}

func writeFileAtomicAt(dirFD int, name string, data []byte, mode uint32, uid, gid int) error {
	return writeFileAtomicAtWithCheck(dirFD, name, data, mode, uid, gid, nil)
}

func writeFileAtomicAtWithCheck(dirFD int, name string, data []byte, mode uint32, uid, gid int, validateTmp func(tmpName string) error) error {
	if err := validateSegment(name); err != nil {
		return err
	}
	tmpName := fmt.Sprintf(".%s.tmp.%d", name, os.Getpid())
	_ = unix.Unlinkat(dirFD, tmpName, 0)

	fd, err := unix.Openat2(dirFD, tmpName, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    uint64(mode),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return fmt.Errorf("create temp %s: %w", tmpName, err)
	}

	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = unix.Unlinkat(dirFD, tmpName, 0)
		}
	}()

	written := 0
	for written < len(data) {
		n, wErr := unix.Write(fd, data[written:])
		if wErr != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("write temp %s: %w", tmpName, wErr)
		}
		written += n
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("fchmod temp %s: %w", tmpName, err)
	}
	if os.Geteuid() == 0 && uid >= 0 && gid >= 0 {
		if err := unix.Fchown(fd, uid, gid); err != nil {
			_ = unix.Close(fd)
			return fmt.Errorf("fchown temp %s: %w", tmpName, err)
		}
	}
	if err := unix.Close(fd); err != nil {
		return fmt.Errorf("close temp %s: %w", tmpName, err)
	}

	if validateTmp != nil {
		if err := validateTmp(tmpName); err != nil {
			return err
		}
	}

	if err := unix.Renameat(dirFD, tmpName, dirFD, name); err != nil {
		return fmt.Errorf("renameat %s -> %s: %w", tmpName, name, err)
	}
	cleanupTmp = false
	return nil
}

// ensureTopLevelDirOwner creates <baseDir>/<name> if missing, verifies it is a real directory
// without following symlinks, and fixes ownership on ONLY that top-level directory descriptor.
func ensureTopLevelDirOwner(baseDir, name string, uid, gid uint32) error {
	if err := validateSegment(name); err != nil {
		return err
	}
	cleanBase := filepath.Clean(baseDir)
	if !filepath.IsAbs(cleanBase) {
		return fmt.Errorf("home base dir must be absolute: %q", baseDir)
	}
	if err := os.MkdirAll(cleanBase, 0o755); err != nil { // #nosec G301 -- container /home root directory
		return fmt.Errorf("ensure base dir %s: %w", cleanBase, err)
	}
	baseFD, err := openRootDir(cleanBase)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(baseFD) }()

	if mkErr := unix.Mkdirat(baseFD, name, 0o750); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
		return fmt.Errorf("mkdirat %s/%s: %w", cleanBase, name, mkErr)
	}
	dirFD, err := unix.Openat2(baseFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return fmt.Errorf("openat2 home %s/%s: %w", cleanBase, name, err)
	}
	defer func() { _ = unix.Close(dirFD) }()

	var st unix.Stat_t
	if err := unix.Fstat(dirFD, &st); err != nil {
		return fmt.Errorf("fstat home %s/%s: %w", cleanBase, name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("home %s/%s is not a directory", cleanBase, name)
	}
	if os.Geteuid() == 0 && (st.Uid != uid || st.Gid != gid) {
		if err := unix.Fchown(dirFD, int(uid), int(gid)); err != nil {
			return fmt.Errorf("fchown top-level home %s/%s: %w", cleanBase, name, err)
		}
	}
	return nil
}

func validateSegment(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return fmt.Errorf("unsafe path segment %q", name)
	}
	return nil
}

func unixSetHostname(name string) error {
	return unix.Sethostname([]byte(name))
}

func closeFD(fd int) error {
	return unix.Close(fd)
}

type waitResult struct {
	pid        int
	exitCode   int
	terminated bool
	reaped     bool
}

func reapOneNonBlocking() (waitResult, error) {
	var ws unix.WaitStatus
	wpid, err := unix.Wait4(-1, &ws, unix.WNOHANG, nil)
	if err != nil {
		return waitResult{}, err
	}
	if wpid <= 0 {
		return waitResult{reaped: false}, nil
	}
	code := 0
	if ws.Exited() {
		code = ws.ExitStatus()
	} else if ws.Signaled() {
		code = 128 + int(ws.Signal())
	}
	return waitResult{
		pid:        wpid,
		exitCode:   code,
		terminated: true,
		reaped:     true,
	}, nil
}
