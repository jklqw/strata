//go:build linux

package quota

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	xqmPrjQuota uintptr = 2 // XQM_PRJQUOTA / PRJQUOTA

	qXGetQuota uintptr = ('X' << 8) + 3 // Q_XGETQUOTA = 0x5803
	qXSetQLim  uintptr = ('X' << 8) + 4 // Q_XSETQLIM  = 0x5804

	fsDquotVersion int8   = 1
	fsProjQuota    int8   = 1 << 1
	fsDQISoft      uint16 = 1 << 0
	fsDQIHard      uint16 = 1 << 1
	fsDQBSoft      uint16 = 1 << 2
	fsDQBHard      uint16 = 1 << 3

	fsXFlagProjInherit uint32  = 0x00000200
	fsIocFSGetXattr    uintptr = 0x801c581f
	fsIocFSSetXattr    uintptr = 0x401c5820
)

// fsDiskQuota mirrors Linux <linux/dqblk_xfs.h> struct fs_disk_quota (112 bytes).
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

// fsXattr mirrors Linux <linux/fs.h> struct fsxattr (28 bytes).
type fsXattr struct {
	Xflags     uint32
	Extsize    uint32
	Nextents   uint32
	Projid     uint32
	Cowextsize uint32
	Pad        [8]byte
}

func init() {
	if unsafe.Sizeof(fsDiskQuota{}) != 112 {
		panic(fmt.Sprintf("fsDiskQuota size = %d, want 112", unsafe.Sizeof(fsDiskQuota{})))
	}
	if unsafe.Sizeof(fsXattr{}) != 28 {
		panic(fmt.Sprintf("fsXattr size = %d, want 28", unsafe.Sizeof(fsXattr{})))
	}
}

type linuxBackend struct{}

func newKernelBackend() Backend {
	return &linuxBackend{}
}

func qCmd(cmd, qtype uintptr) uintptr {
	return (cmd << 8) | (qtype & 0x00ff)
}

// SetProjectIDRecursive sets fsx_projid on the target subtree beneath baseDir and marks all
// directories with FS_XFLAG_PROJINHERIT using descriptor-safe openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS).
// Symlinks, FIFOs, sockets, and device nodes are never followed or blocked upon.
func (b *linuxBackend) SetProjectIDRecursive(baseDir string, relPath string, projID uint32) error {
	rootFD, err := unix.Open(baseDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open base dir %s: %w", baseDir, err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	targetFD, err := unix.Openat2(rootFD, relPath, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return fmt.Errorf("openat2 %s: %w", relPath, err)
	}
	defer func() { _ = unix.Close(targetFD) }()

	return applyProjIDTreeFD(targetFD, projID, true)
}

func applyProjIDTreeFD(dirFD int, projID uint32, isDir bool) error {
	if err := ensureFDProjID(dirFD, projID, isDir); err != nil {
		return err
	}
	if !isDir {
		return nil
	}

	// Dup dirFD so fdopendir/Readdir doesn't close our traversal descriptor prematurely.
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(dupFD), "quota-dir")
	names, rErr := f.Readdirnames(-1)
	_ = f.Close()
	if rErr != nil {
		return rErr
	}

	for _, name := range names {
		if name == "." || name == ".." {
			continue
		}
		var st unix.Stat_t
		if sErr := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); sErr != nil {
			if errors.Is(sErr, unix.ENOENT) {
				continue
			}
			return sErr
		}
		ftype := st.Mode & unix.S_IFMT
		if ftype != unix.S_IFDIR && ftype != unix.S_IFREG {
			// Skip symlinks, FIFOs, sockets, device nodes safely without opening/blocking.
			continue
		}
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC
		if ftype == unix.S_IFDIR {
			flags |= unix.O_DIRECTORY
		}
		childFD, oErr := unix.Openat2(dirFD, name, &unix.OpenHow{
			Flags:   uint64(flags), // #nosec G115 -- positive bitmask
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if oErr != nil {
			if errors.Is(oErr, unix.ENOENT) || errors.Is(oErr, unix.ELOOP) || errors.Is(oErr, unix.ENOTDIR) {
				continue
			}
			return oErr
		}
		var childSt unix.Stat_t
		if fstatErr := unix.Fstat(childFD, &childSt); fstatErr != nil {
			_ = unix.Close(childFD)
			continue
		}
		childType := childSt.Mode & unix.S_IFMT
		if childType != unix.S_IFDIR && childType != unix.S_IFREG {
			_ = unix.Close(childFD)
			continue
		}
		walkErr := applyProjIDTreeFD(childFD, projID, childType == unix.S_IFDIR)
		_ = unix.Close(childFD)
		if walkErr != nil {
			return walkErr
		}
	}
	return nil
}

func ensureFDProjID(fd int, projID uint32, isDir bool) error {
	var attr fsXattr
	if err := ioctlFSGetXattr(fd, &attr); err != nil {
		if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("%w: FS_IOC_FSGETXATTR failed: %w", ErrUnsupported, err)
		}
		return fmt.Errorf("FS_IOC_FSGETXATTR: %w", err)
	}
	wantFlags := attr.Xflags
	if isDir {
		wantFlags |= fsXFlagProjInherit
	}
	if attr.Projid == projID && attr.Xflags == wantFlags {
		return nil
	}
	attr.Projid = projID
	attr.Xflags = wantFlags
	if err := ioctlFSSetXattr(fd, &attr); err != nil {
		if errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("%w: FS_IOC_FSSETXATTR failed: %w", ErrUnsupported, err)
		}
		return fmt.Errorf("FS_IOC_FSSETXATTR: %w", err)
	}
	return nil
}

func ioctlFSGetXattr(fd int, attr *fsXattr) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFSGetXattr, uintptr(unsafe.Pointer(attr))) // #nosec G103 -- Linux FS_IOC_FSGETXATTR ioctl struct pointer
	if errno != 0 {
		return errno
	}
	return nil
}

func ioctlFSSetXattr(fd int, attr *fsXattr) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFSSetXattr, uintptr(unsafe.Pointer(attr))) // #nosec G103 -- Linux FS_IOC_FSSETXATTR ioctl struct pointer
	if errno != 0 {
		return errno
	}
	return nil
}

// GetProjectQuota reads live kernel block & inode usage/limits via SYS_QUOTACTL_FD (or SYS_QUOTACTL fallback).
func (b *linuxBackend) GetProjectQuota(mountPath string, projID uint32) (ProjectQuotaState, error) {
	var dq fsDiskQuota
	err := quotactl(mountPath, qCmd(qXGetQuota, xqmPrjQuota), projID, &dq)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH) {
			return ProjectQuotaState{}, nil
		}
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTTY) || errors.Is(err, unix.EINVAL) {
			return ProjectQuotaState{}, fmt.Errorf("%w: Q_XGETQUOTA failed: %w", ErrUnsupported, err)
		}
		return ProjectQuotaState{}, fmt.Errorf("Q_XGETQUOTA proj=%d: %w", projID, err)
	}
	return ProjectQuotaState{
		BytesUsed:    dq.BCount * BBSize,
		InodesUsed:   dq.ICount,
		BlkSoftBytes: dq.BlkSoftlimit * BBSize,
		BlkHardBytes: dq.BlkHardlimit * BBSize,
		InoSoft:      dq.InoSoftlimit,
		InoHard:      dq.InoHardlimit,
		Active:       true,
	}, nil
}

// SetProjectQuota applies hard & soft block/inode limits for projID.
func (b *linuxBackend) SetProjectQuota(mountPath string, projID uint32, blkSoftBB, blkHardBB, inoSoft, inoHard uint64) error {
	dq := fsDiskQuota{
		Version:      fsDquotVersion,
		Flags:        fsProjQuota,
		Fieldmask:    fsDQBSoft | fsDQBHard | fsDQISoft | fsDQIHard,
		ID:           projID,
		BlkSoftlimit: blkSoftBB,
		BlkHardlimit: blkHardBB,
		InoSoftlimit: inoSoft,
		InoHardlimit: inoHard,
	}
	if err := quotactl(mountPath, qCmd(qXSetQLim, xqmPrjQuota), projID, &dq); err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			return fmt.Errorf("%w: Q_XSETQLIM failed: %w", ErrUnsupported, err)
		}
		return fmt.Errorf("Q_XSETQLIM proj=%d: %w", projID, err)
	}
	return nil
}

// ClearProjectQuota removes block and inode limits (sets 0 = unlimited) before project ID recycling.
func (b *linuxBackend) ClearProjectQuota(mountPath string, projID uint32) error {
	return b.SetProjectQuota(mountPath, projID, 0, 0, 0, 0)
}

func quotactl(mountPath string, cmd uintptr, projID uint32, dq *fsDiskQuota) error {
	fd, err := unix.Open(mountPath, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()

	_, _, errno := unix.Syscall6(
		unix.SYS_QUOTACTL_FD,
		uintptr(fd),
		cmd,
		uintptr(projID),
		uintptr(unsafe.Pointer(dq)), // #nosec G103 -- Linux quotactl_fd struct pointer
		0,
		0,
	)
	if errno == 0 {
		return nil
	}
	if !errors.Is(errno, unix.ENOSYS) {
		return errno
	}

	// Kernel < 5.14 fallback: use SYS_QUOTACTL with backing device path from /proc/self/mountinfo.
	devPath, devErr := resolveMountDevice(mountPath)
	if devErr != nil {
		return devErr
	}
	special, ptrErr := unix.BytePtrFromString(devPath)
	if ptrErr != nil {
		return ptrErr
	}
	_, _, errno = unix.Syscall6(
		unix.SYS_QUOTACTL,
		cmd,
		uintptr(unsafe.Pointer(special)), // #nosec G103 -- Linux quotactl device C string
		uintptr(projID),
		uintptr(unsafe.Pointer(dq)), // #nosec G103 -- Linux quotactl struct pointer
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

func resolveMountDevice(targetPath string) (string, error) {
	absTarget, err := filepath.Abs(filepath.Clean(targetPath))
	if err != nil {
		return "", err
	}
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	var bestMount, bestDev string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		fields := strings.Fields(pre)
		if len(fields) < 5 {
			continue
		}
		mp := unescapeMountField(fields[4])
		postFields := strings.Fields(post)
		if len(postFields) < 2 {
			continue
		}
		dev := unescapeMountField(postFields[1])
		if absTarget == mp || (mp == "/" && strings.HasPrefix(absTarget, "/")) || strings.HasPrefix(absTarget, mp+"/") {
			if len(mp) > len(bestMount) {
				bestMount = mp
				bestDev = dev
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if bestDev == "" {
		return "", fmt.Errorf("no mount device found for %s", absTarget)
	}
	return bestDev, nil
}

func unescapeMountField(s string) string {
	s = strings.ReplaceAll(s, `\040`, " ")
	s = strings.ReplaceAll(s, `\011`, "\t")
	s = strings.ReplaceAll(s, `\012`, "\n")
	s = strings.ReplaceAll(s, `\134`, `\`)
	return s
}

// MeasureTreeSoftDU performs a safe descriptor-based walk counting unique (dev, ino) allocated bytes
// and inode count inside baseDir/relPath without following symlinks or blocking on FIFOs.
// Used ONLY in dev-only soft-du mode (never on merged rootfs/).
func MeasureTreeSoftDU(baseDir string, relPath string) (uint64, uint64, error) {
	rootFD, err := unix.Open(baseDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	defer func() { _ = unix.Close(rootFD) }()

	targetFD, err := unix.Openat2(rootFD, relPath, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return 0, 0, nil
		}
		return 0, 0, err
	}
	defer func() { _ = unix.Close(targetFD) }()

	seen := make(map[devIno]struct{})
	var rootSt unix.Stat_t
	var bytesTotal, inodesTotal uint64
	if err := unix.Fstat(targetFD, &rootSt); err == nil {
		seen[devIno{dev: rootSt.Dev, ino: rootSt.Ino}] = struct{}{}
		inodesTotal++
	}
	err = walkSoftDUFD(targetFD, seen, &bytesTotal, &inodesTotal)
	return bytesTotal, inodesTotal, err
}

type devIno struct {
	dev uint64
	ino uint64
}

func walkSoftDUFD(dirFD int, seen map[devIno]struct{}, bytesTotal, inodesTotal *uint64) error {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(dupFD), "softdu-dir")
	names, rErr := f.Readdirnames(-1)
	_ = f.Close()
	if rErr != nil {
		return rErr
	}

	for _, name := range names {
		if name == "." || name == ".." {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		key := devIno{dev: st.Dev, ino: st.Ino}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		*inodesTotal++

		ftype := st.Mode & unix.S_IFMT
		switch ftype {
		case unix.S_IFDIR:
			childFD, oErr := unix.Openat2(dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if oErr != nil {
				continue
			}
			wErr := walkSoftDUFD(childFD, seen, bytesTotal, inodesTotal)
			_ = unix.Close(childFD)
			if wErr != nil {
				return wErr
			}
		default:
			if st.Blocks > 0 {
				*bytesTotal += uint64(st.Blocks) * BBSize // #nosec G115 -- non-negative st_blocks
			} else if ftype == unix.S_IFREG && st.Size > 0 {
				*bytesTotal += uint64(st.Size) // #nosec G115 -- positive regular file size
			}
		}
	}
	return nil
}
