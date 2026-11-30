//go:build linux

package cgroup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type oomWatchHandle struct {
	once   sync.Once
	wakeW  int
	doneCh chan struct{}
}

func (h *oomWatchHandle) stop() {
	if h == nil {
		return
	}
	h.once.Do(func() {
		if h.wakeW >= 0 {
			_ = unix.Close(h.wakeW)
			h.wakeW = -1
		}
	})
	if h.doneCh != nil {
		<-h.doneCh
	}
}

func openRootDir(rootDir string) (int, error) {
	clean := filepath.Clean(rootDir)
	if !filepath.IsAbs(clean) || strings.ContainsRune(clean, '\x00') {
		return -1, fmt.Errorf("%w: cgroup root dir must be absolute (%q)", ErrInvalidConfig, rootDir)
	}
	fd, err := unix.Open(clean, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("open cgroup root %s: %w", clean, err)
	}
	return fd, nil
}

func openSubdirAt(parentFD int, seg string, create bool) (int, error) {
	if err := validateSliceSegment(seg); err != nil {
		return -1, err
	}
	if create {
		if mkErr := unix.Mkdirat(parentFD, seg, 0o755); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return -1, fmt.Errorf("mkdirat %s: %w", seg, mkErr)
		}
	}
	fd, err := unix.Openat2(parentFD, seg, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, fmt.Errorf("%w: %s", ErrNotFound, seg)
		}
		return -1, fmt.Errorf("openat2 %s: %w", seg, err)
	}
	return fd, nil
}

func openTargetDirFD(rootDir, slice, scope string, create bool) (int, error) {
	rootFD, err := openRootDir(rootDir)
	if err != nil {
		return -1, err
	}
	sliceFD, err := openSubdirAt(rootFD, slice, create)
	_ = unix.Close(rootFD)
	if err != nil {
		return -1, err
	}
	if scope == "" {
		return sliceFD, nil
	}
	scopeFD, err := openSubdirAt(sliceFD, scope, create)
	_ = unix.Close(sliceFD)
	if err != nil {
		return -1, err
	}
	return scopeFD, nil
}

func readFileAtFD(dirFD int, filename string) ([]byte, error) {
	if err := validateSliceSegment(filename); err != nil {
		return nil, err
	}
	fd, err := unix.Openat2(dirFD, filename, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filename)
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

func writeFileAtFD(dirFD int, filename string, data []byte) error {
	if err := validateSliceSegment(filename); err != nil {
		return err
	}
	fd, err := unix.Openat2(dirFD, filename, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return err
	}
	// Truncate regular files when writing in fake cgroupfs tests; ignore EINVAL on kernfs.
	_ = unix.Ftruncate(fd, 0)
	written := 0
	for written < len(data) {
		n, wErr := unix.Write(fd, data[written:])
		if wErr != nil {
			_ = unix.Close(fd)
			return wErr
		}
		written += n
	}
	return unix.Close(fd)
}

func readFileInSubdir(rootDir, slice, scope, filename string) ([]byte, error) {
	dirFD, err := openTargetDirFD(rootDir, slice, scope, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = unix.Close(dirFD) }()
	return readFileAtFD(dirFD, filename)
}

func writeFileInSubdir(rootDir, slice, scope, filename string, data []byte, bestEffort bool) error {
	dirFD, err := openTargetDirFD(rootDir, slice, scope, false)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(dirFD) }()
	wErr := writeFileAtFD(dirFD, filename, data)
	if wErr != nil && bestEffort && (errors.Is(wErr, unix.ENOENT) || errors.Is(wErr, unix.EOPNOTSUPP) || errors.Is(wErr, unix.ENODEV)) {
		return nil
	}
	return wErr
}

func pathExistsInSubdir(rootDir, slice, scope string) (bool, error) {
	dirFD, err := openTargetDirFD(rootDir, slice, scope, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, err
	}
	_ = unix.Close(dirFD)
	return true, nil
}

func enableSliceControllers(rootDir, slice string) error {
	rootFD, err := openRootDir(rootDir)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(rootFD) }()

	sliceFD, err := openSubdirAt(rootFD, slice, true)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(sliceFD) }()

	availRaw, err := readFileAtFD(sliceFD, "cgroup.controllers")
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("read %s/cgroup.controllers: %w", slice, err)
	}
	avail := make(map[string]bool)
	for _, f := range strings.Fields(string(availRaw)) {
		avail[f] = true
	}

	curRaw, _ := readFileAtFD(sliceFD, "cgroup.subtree_control")
	enabled := make(map[string]bool)
	for _, f := range strings.Fields(string(curRaw)) {
		enabled[f] = true
	}

	var toEnable []string
	for _, want := range []string{"cpu", "memory", "pids", "io"} {
		if avail[want] && !enabled[want] {
			toEnable = append(toEnable, "+"+want)
		}
	}
	if len(toEnable) == 0 {
		return nil
	}
	if err := writeFileAtFD(sliceFD, "cgroup.subtree_control", []byte(strings.Join(toEnable, " "))); err != nil {
		return fmt.Errorf("enable controllers (%s) on %s: %w", strings.Join(toEnable, " "), slice, err)
	}
	return nil
}

func removeScopeAndProcesses(ctx context.Context, rootDir, slice, scope string) error {
	rootFD, err := openRootDir(rootDir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer func() { _ = unix.Close(rootFD) }()

	sliceFD, err := openSubdirAt(rootFD, slice, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer func() { _ = unix.Close(sliceFD) }()

	scopeFD, err := openSubdirAt(sliceFD, scope, false)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}

	// Ensure frozen tasks can actually be reaped before killing.
	if rawFreeze, rErr := readFileAtFD(scopeFD, "cgroup.freeze"); rErr == nil && strings.TrimSpace(string(rawFreeze)) == "1" {
		_ = writeFileAtFD(scopeFD, "cgroup.freeze", []byte("0"))
	}

	// Prefer kernel cgroup.kill if available (Linux >= 5.14), and drain cgroup.procs with SIGKILL fallback.
	_ = writeFileAtFD(scopeFD, "cgroup.kill", []byte("1"))

	drainDeadline := time.Now().Add(3 * time.Second)
	for {
		rawProcs, pErr := readFileAtFD(scopeFD, "cgroup.procs")
		if pErr != nil || len(bytes.TrimSpace(rawProcs)) == 0 {
			break
		}
		for _, field := range strings.Fields(string(rawProcs)) {
			if pid, convErr := strconv.Atoi(field); convErr == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		if time.Now().After(drainDeadline) || ctx.Err() != nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	_ = unix.Close(scopeFD)

	for attempt := 0; attempt < 20; attempt++ {
		rmErr := unix.Unlinkat(sliceFD, scope, unix.AT_REMOVEDIR)
		if rmErr == nil || errors.Is(rmErr, unix.ENOENT) {
			return nil
		}
		if !errors.Is(rmErr, unix.EBUSY) && !errors.Is(rmErr, unix.ENOTEMPTY) {
			return fmt.Errorf("rmdir cgroup scope %s/%s: %w", slice, scope, rmErr)
		}
		time.Sleep(25 * time.Millisecond)
	}
	return fmt.Errorf("rmdir cgroup scope %s/%s timed out (processes still draining)", slice, scope)
}

func listScopesInSlice(rootDir, slice string) ([]string, error) {
	sliceFD, err := openTargetDirFD(rootDir, slice, "", false)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, unix.ENOENT) {
			return nil, nil
		}
		return nil, err
	}
	f := os.NewFile(uintptr(sliceFD), slice)
	defer func() { _ = f.Close() }()

	entries, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && strings.HasSuffix(e.Name(), ".scope") {
			id := strings.TrimSuffix(e.Name(), ".scope")
			if id != "" {
				out = append(out, id)
			}
		}
	}
	return out, nil
}

func removeDirIfEmpty(rootDir, seg string) error {
	if err := validateSliceSegment(seg); err != nil {
		return err
	}
	rootFD, err := openRootDir(rootDir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer func() { _ = unix.Close(rootFD) }()
	rmErr := unix.Unlinkat(rootFD, seg, unix.AT_REMOVEDIR)
	if rmErr == nil || errors.Is(rmErr, unix.ENOENT) || errors.Is(rmErr, unix.EBUSY) || errors.Is(rmErr, unix.ENOTEMPTY) {
		return nil
	}
	return rmErr
}

func discoverBlockDevice(dataDir string) (string, error) {
	clean := filepath.Clean(dataDir)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("data dir must be absolute: %q", dataDir)
	}
	var st unix.Stat_t
	if err := unix.Stat(clean, &st); err != nil {
		return "", err
	}
	maj := unix.Major(st.Dev)
	min := unix.Minor(st.Dev)
	if maj == 0 {
		return "", nil
	}
	partFlag := fmt.Sprintf("/sys/dev/block/%d:%d/partition", maj, min)
	if _, err := os.Stat(partFlag); err == nil {
		parentDevPath := fmt.Sprintf("/sys/dev/block/%d:%d/../dev", maj, min)
		if raw, rErr := os.ReadFile(parentDevPath); rErr == nil { // #nosec G304 -- reading kernel sysfs device major:minor
			trimmed := strings.TrimSpace(string(raw))
			if trimmed != "" {
				return trimmed, nil
			}
		}
	}
	return fmt.Sprintf("%d:%d", maj, min), nil
}

func moveCurrentProcessToSubdir(rootDir, daemonSlice string, memoryMinBytes int64) (string, error) {
	origCgroup := ""
	if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if strings.HasPrefix(line, "0::") {
				origCgroup = strings.TrimPrefix(line, "0::")
				break
			}
		}
	}

	sliceFD, err := openTargetDirFD(rootDir, daemonSlice, "", true)
	if err != nil {
		return "", err
	}
	defer func() { _ = unix.Close(sliceFD) }()

	if memoryMinBytes > 0 {
		_ = writeFileAtFD(sliceFD, "memory.min", []byte(strconv.FormatInt(memoryMinBytes, 10)))
	}
	pidData := []byte(strconv.Itoa(os.Getpid()) + "\n")
	if err := writeFileAtFD(sliceFD, "cgroup.procs", pidData); err != nil {
		return "", fmt.Errorf("attach daemon pid to %s: %w", daemonSlice, err)
	}
	return origCgroup, nil
}

func restoreProcessCgroup(rootDir, origRel string) error {
	if origRel == "" {
		origRel = "/"
	}
	rel := strings.TrimPrefix(filepath.Clean(origRel), "/")
	dir := filepath.Clean(rootDir)
	if rel != "" && rel != "." {
		for _, seg := range strings.Split(rel, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return nil
			}
		}
		dir = filepath.Join(dir, rel)
	}
	dirFD, err := openRootDir(dir)
	if err != nil {
		// Fall back to root cgroup dir if original transient scope no longer exists.
		dirFD, err = openRootDir(rootDir)
		if err != nil {
			return err
		}
	}
	defer func() { _ = unix.Close(dirFD) }()
	return writeFileAtFD(dirFD, "cgroup.procs", []byte(strconv.Itoa(os.Getpid())+"\n"))
}

func startMemoryEventsWatcher(
	ctx context.Context,
	rootDir, slice, scope string,
	onEvents func(MemoryEvents, error),
) (*oomWatchHandle, error) {
	scopeFD, err := openTargetDirFD(rootDir, slice, scope, false)
	if err != nil {
		return nil, err
	}
	evFD, err := unix.Openat2(scopeFD, "memory.events", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		_ = unix.Close(scopeFD)
		return nil, fmt.Errorf("openat2 %s/memory.events: %w", scope, err)
	}

	inFD, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		_ = unix.Close(evFD)
		_ = unix.Close(scopeFD)
		return nil, fmt.Errorf("inotify_init1: %w", err)
	}
	if _, err := unix.InotifyAddWatch(inFD, fmt.Sprintf("/proc/self/fd/%d", evFD), unix.IN_MODIFY|unix.IN_DELETE_SELF); err != nil {
		_ = unix.Close(inFD)
		_ = unix.Close(evFD)
		_ = unix.Close(scopeFD)
		return nil, fmt.Errorf("inotify_add_watch memory.events: %w", err)
	}
	_ = unix.Close(evFD)

	var wakePipe [2]int
	if err := unix.Pipe2(wakePipe[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		_ = unix.Close(inFD)
		_ = unix.Close(scopeFD)
		return nil, fmt.Errorf("pipe2: %w", err)
	}

	handle := &oomWatchHandle{
		wakeW:  wakePipe[1],
		doneCh: make(chan struct{}),
	}

	go func() {
		defer close(handle.doneCh)
		defer func() { _ = unix.Close(wakePipe[0]) }()
		defer func() { _ = unix.Close(inFD) }()
		defer func() { _ = unix.Close(scopeFD) }()

		go func() {
			<-ctx.Done()
			handle.once.Do(func() {
				if handle.wakeW >= 0 {
					_ = unix.Close(handle.wakeW)
					handle.wakeW = -1
				}
			})
		}()

		pfds := []unix.PollFd{
			{Fd: int32(inFD), Events: unix.POLLIN},                       // #nosec G115 -- valid small fd
			{Fd: int32(wakePipe[0]), Events: unix.POLLIN | unix.POLLHUP}, // #nosec G115 -- valid small fd
		}
		inBuf := make([]byte, 4096)

		readAndEmit := func() bool {
			raw, rErr := readFileAtFD(scopeFD, "memory.events")
			if rErr != nil {
				if errors.Is(rErr, unix.ENOENT) || errors.Is(rErr, unix.ENODEV) {
					return false
				}
				onEvents(MemoryEvents{}, rErr)
				return true
			}
			onEvents(ParseMemoryEvents(string(raw)), nil)
			return true
		}

		for {
			if ctx.Err() != nil {
				return
			}
			n, pErr := unix.Poll(pfds, 200)
			if pErr != nil {
				if errors.Is(pErr, unix.EINTR) {
					continue
				}
				return
			}
			if pfds[1].Revents != 0 || ctx.Err() != nil {
				return
			}
			if n > 0 && pfds[0].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLHUP) != 0 {
				for {
					_, readErr := unix.Read(inFD, inBuf)
					if readErr != nil {
						break
					}
				}
			}
			if !readAndEmit() {
				return
			}
		}
	}()

	return handle, nil
}

func isNotExistErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) || errors.Is(err, ErrNotFound)
}

func closeFDImpl(fd int) error {
	return unix.Close(fd)
}
