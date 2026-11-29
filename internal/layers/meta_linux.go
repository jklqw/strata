//go:build linux

package layers

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"syscall"

	"golang.org/x/sys/unix"
)

func lstatMeta(path string, fi os.FileInfo) (entryStat, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return entryStat{}, fmt.Errorf("unexpected stat type %T for %s", fi.Sys(), path)
	}
	xattrs, err := readXattrsLinux(path)
	if err != nil {
		return entryStat{}, err
	}
	var devMajor, devMinor uint32
	if fi.Mode()&os.ModeDevice != 0 {
		devMajor = unix.Major(st.Rdev)
		devMinor = unix.Minor(st.Rdev)
	}
	return entryStat{
		uid:      st.Uid,
		gid:      st.Gid,
		mode:     st.Mode & 0o7777,
		size:     uint64(max(st.Size, 0)), // #nosec G115 -- guarded non-negative
		devMajor: devMajor,
		devMinor: devMinor,
		mtimeSec: st.Mtim.Sec,
		mtimeNS:  st.Mtim.Nsec,
		ctimeSec: st.Ctim.Sec,
		ctimeNS:  st.Ctim.Nsec,
		xattrs:   xattrs,
	}, nil
}

func readXattrsLinux(path string) ([]xattrKV, error) {
	sz, err := unix.Llistxattr(path, nil)
	if err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENODATA) {
			return nil, nil
		}
		return nil, fmt.Errorf("llistxattr %s: %w", path, err)
	}
	if sz <= 0 {
		return nil, nil
	}
	buf := make([]byte, sz)
	n, err := unix.Llistxattr(path, buf)
	if err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENODATA) {
			return nil, nil
		}
		return nil, fmt.Errorf("llistxattr %s: %w", path, err)
	}
	buf = buf[:n]

	var keys []string
	start := 0
	for i, b := range buf {
		if b == 0 {
			if i > start {
				keys = append(keys, string(buf[start:i]))
			}
			start = i + 1
		}
	}
	if len(keys) == 0 {
		return nil, nil
	}
	slices.Sort(keys)

	out := make([]xattrKV, 0, len(keys))
	for _, k := range keys {
		vsz, err := unix.Lgetxattr(path, k, nil)
		if err != nil {
			if errors.Is(err, unix.ENODATA) || errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
				continue
			}
			return nil, fmt.Errorf("lgetxattr %s (%s): %w", path, k, err)
		}
		val := make([]byte, vsz)
		if vsz > 0 {
			vn, err := unix.Lgetxattr(path, k, val)
			if err != nil {
				return nil, fmt.Errorf("lgetxattr %s (%s): %w", path, k, err)
			}
			val = val[:vn]
		}
		out = append(out, xattrKV{key: k, value: val})
	}
	return out, nil
}

// readFileBeneath reads rel inside dirPath using openat2 with RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS.
func readFileBeneath(dirPath, rel string, maxBytes int64) ([]byte, error) {
	dfd, err := unix.Open(dirPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dfd) }()

	fd, err := unix.Openat2(dfd, rel, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), rel)
	defer func() { _ = f.Close() }()

	if maxBytes > 0 {
		return io.ReadAll(io.LimitReader(f, maxBytes))
	}
	return io.ReadAll(f)
}
