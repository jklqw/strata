//go:build linux

package testharness

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	xqmPrjQuota uintptr = 2
	qXSetQLim   uintptr = ('X' << 8) + 4
	fsDquotVer  int8    = 1
	fsProjQuota int8    = 1 << 1
	fsDQAll             = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3)
)

type fsDiskQuota struct {
	Version      int8
	Flags        int8
	Fieldmask    uint16
	ID           uint32
	BlkHardlimit uint64
	BlkSoftlimit uint64
	InoHardlimit uint64
	InoSoftlimit uint64
	BCount       uint64
	ICount       uint64
	ITimer       int32
	BTimer       int32
	IWarns       uint16
	BWarns       uint16
	ITimerHi     int8
	BTimerHi     int8
	RTBTimerHi   int8
	Padding2     int8
	RTBHardlimit uint64
	RTBSoftlimit uint64
	RTBCount     uint64
	RTBTimer     int32
	RTBWarns     uint16
	Padding3     int16
	Padding4     [8]byte
}

// SweepStaleTestDirs removes any leftover directories matching prefix under <dataDir>/tmp,
// unmounting nested mounts, tearing down orphaned sandbox resources inside them, and clearing
// any XFS project quotas in [projIDBase, projIDBase+projIDSpan). Safe to call in TestMain.
func SweepStaleTestDirs(dataDir, prefix string, projIDBase, projIDSpan uint32) error {
	if dataDir == "" || prefix == "" || strings.Contains(prefix, "/") || prefix == "." || prefix == ".." {
		return fmt.Errorf("invalid sweep arguments dataDir=%q prefix=%q", dataDir, prefix)
	}
	if projIDBase > 0 && projIDSpan > 0 {
		ClearXFSProjectIDRange(dataDir, projIDBase, projIDSpan)
	}
	tmpDir := filepath.Join(dataDir, "tmp")
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var firstErr error
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		if cErr := CleanupWorkRoot(filepath.Join(tmpDir, e.Name()), dataDir, 0, 0); cErr != nil && firstErr == nil {
			firstErr = cErr
		}
	}
	return firstErr
}

// CleanupWorkRoot thoroughly tears down any processes, mounts, network namespaces, cgroups,
// XFS project quota records, read-only permissions, and files under workRoot.
func CleanupWorkRoot(workRoot, dataDir string, projIDBase, projIDSpan uint32) error {
	if workRoot == "" || workRoot == "/" {
		return fmt.Errorf("refuse cleanup of %q", workRoot)
	}

	// Collect sandbox IDs before removing files so cgroup/netns/process teardown catches orphans.
	sbIDs := listWorkRootSandboxIDs(workRoot)
	if len(sbIDs) > 0 {
		cleanupOrphanedSandboxResources(sbIDs)
	}

	// Kill any lingering daemon holding this workRoot open (matched by workRoot in cmdline).
	killProcessesWithMarker(workRoot)

	// Unmount nested mountpoints beneath workRoot (longest path first: rootfs, idmap/*, layers, images).
	unmountSubtree(workRoot)

	// Make any sealed read-only layer/sandbox trees writable before deletion and remove files first
	// so XFS project blocks/inodes drop to zero.
	chmodDirsWritableRooted(workRoot)
	rmErr := os.RemoveAll(workRoot)

	if dataDir != "" && projIDBase > 0 && projIDSpan > 0 {
		ClearXFSProjectIDRange(dataDir, projIDBase, projIDSpan)
	}
	if dataDir != "" {
		if fd, oErr := unix.Open(dataDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); oErr == nil {
			_ = unix.Syncfs(fd)
			_ = unix.Close(fd)
		}
	}
	return rmErr
}

// ClearXFSProjectIDRange clears XFS project quota limits (0 = unlimited) across [base, base+span).
func ClearXFSProjectIDRange(dataDir string, base, span uint32) {
	if dataDir == "" || base == 0 || span == 0 {
		return
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dataDir, &st); err != nil || st.Type != unix.XFS_SUPER_MAGIC {
		return
	}
	fd, err := unix.Open(dataDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	defer func() { _ = unix.Close(fd) }()

	cmd := (qXSetQLim << 8) | (xqmPrjQuota & 0xff)
	for i := range span {
		id := base + i
		dq := fsDiskQuota{
			Version:   fsDquotVer,
			Flags:     fsProjQuota,
			Fieldmask: fsDQAll,
			ID:        id,
		}
		_, _, _ = unix.Syscall6(
			unix.SYS_QUOTACTL_FD,
			uintptr(fd),
			cmd,
			uintptr(id),
			uintptr(unsafe.Pointer(&dq)), // #nosec G103 -- fixed kernel quotactl_fd ABI struct
			0,
			0,
		)
	}
}

func listWorkRootSandboxIDs(workRoot string) []string {
	entries, err := os.ReadDir(filepath.Join(workRoot, "sandboxes"))
	if err != nil {
		return nil
	}
	var ids []string
	for _, e := range entries {
		if e.IsDir() && strings.HasPrefix(e.Name(), "sbx_") {
			ids = append(ids, e.Name())
		}
	}
	return ids
}

func cleanupOrphanedSandboxResources(sbIDs []string) {
	sbSet := make(map[string]struct{}, len(sbIDs))
	for _, id := range sbIDs {
		sbSet[id] = struct{}{}
	}
	// Kill any processes inside /strata.slice/<id>.scope.
	if entries, err := os.ReadDir("/proc"); err == nil {
		selfPID := os.Getpid()
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			pid, err := strconv.Atoi(e.Name())
			if err != nil || pid <= 1 || pid == selfPID {
				continue
			}
			cg, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cgroup")) // #nosec G304 -- procfs cgroup scan
			for _, id := range sbIDs {
				if strings.Contains(string(cg), id+".scope") {
					_ = syscall.Kill(pid, syscall.SIGKILL)
					break
				}
			}
		}
	}
	for id := range sbSet {
		_ = os.Remove(filepath.Join("/sys/fs/cgroup/strata.slice", id+".scope"))
		_, _ = runCmd(context.Background(), "ip", "netns", "delete", "strata-"+id)
	}
}

func killProcessesWithMarker(marker string) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	selfPID := os.Getpid()
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		raw, rErr := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline")) // #nosec G304 -- procfs cmdline scan
		if rErr != nil {
			continue
		}
		cmdline := strings.ReplaceAll(string(raw), "\x00", " ")
		if strings.Contains(cmdline, marker) && !strings.Contains(cmdline, ".test ") && !strings.Contains(cmdline, "go test") {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

func unmountSubtree(root string) {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return
	}
	cleanRoot := filepath.Clean(root)
	var targets []string
	for _, rec := range ParseMountInfo(string(raw)) {
		mp := filepath.Clean(rec.MountPoint)
		if mp == cleanRoot || strings.HasPrefix(mp, cleanRoot+"/") {
			targets = append(targets, mp)
		}
	}
	sort.Slice(targets, func(i, j int) bool {
		return len(targets[i]) > len(targets[j])
	})
	for _, mp := range targets {
		_ = syscall.Unmount(mp, syscall.MNT_DETACH)
	}
}

func chmodDirsWritableRooted(root string) {
	rootFD, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return
	}
	stack := []int{rootFD}
	for len(stack) > 0 {
		fd := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		_ = unix.Fchmod(fd, 0o755)
		dupFD, dErr := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
		if dErr != nil {
			_ = unix.Close(fd)
			continue
		}
		f := os.NewFile(uintptr(dupFD), "dir")
		entries, rErr := f.ReadDir(-1)
		_ = f.Close()
		if rErr == nil {
			for _, ent := range entries {
				if !ent.IsDir() {
					continue
				}
				childFD, oErr := unix.Openat2(fd, ent.Name(), &unix.OpenHow{
					Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
					Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
				})
				if oErr == nil {
					stack = append(stack, childFD)
				}
			}
		}
		_ = unix.Close(fd)
	}
}
