//go:build linux

package runtime

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/snapshot"
)

func openat2Dir(parentFD int, rel string) (int, error) {
	return unix.Openat2(parentFD, rel, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
}

func openSandboxRootFD(sbDir string) (int, error) {
	return unix.Open(sbDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

func moveDirsToTrashRooted(sbDir, trashName string, dirs []string) error {
	sbFD, err := openSandboxRootFD(sbDir)
	if err != nil {
		return fmt.Errorf("open sandbox dir: %w", err)
	}
	defer func() { _ = unix.Close(sbFD) }()

	if err := unix.Mkdirat(sbFD, trashName, 0o700); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("create trash dir %s: %w", trashName, err)
	}
	trashFD, err := openat2Dir(sbFD, trashName)
	if err != nil {
		return fmt.Errorf("open trash dir %s: %w", trashName, err)
	}
	defer func() { _ = unix.Close(trashFD) }()

	var moved []string
	rollback := func() {
		for i := len(moved) - 1; i >= 0; i-- {
			_ = unix.Renameat2(trashFD, moved[i], sbFD, moved[i], unix.RENAME_NOREPLACE)
		}
		_ = unix.Unlinkat(sbFD, trashName, unix.AT_REMOVEDIR)
	}

	for _, d := range dirs {
		var st unix.Stat_t
		if err := unix.Fstatat(sbFD, d, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			rollback()
			return fmt.Errorf("stat %s before trash move: %w", d, err)
		}
		if err := unix.Renameat2(sbFD, d, trashFD, d, unix.RENAME_NOREPLACE); err != nil {
			rollback()
			return fmt.Errorf("move %s to trash: %w", d, err)
		}
		moved = append(moved, d)
	}
	_ = unix.Fsync(trashFD)
	_ = unix.Fsync(sbFD)
	return nil
}

func restoreDirsFromTrashRooted(sbDir, trashName string, dirs []string) error {
	sbFD, err := openSandboxRootFD(sbDir)
	if err != nil {
		return fmt.Errorf("open sandbox dir: %w", err)
	}
	defer func() { _ = unix.Close(sbFD) }()

	trashFD, err := openat2Dir(sbFD, trashName)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("open trash dir %s: %w", trashName, err)
	}
	defer func() { _ = unix.Close(trashFD) }()

	for _, d := range dirs {
		var st unix.Stat_t
		if err := unix.Fstatat(trashFD, d, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return fmt.Errorf("stat %s in trash: %w", d, err)
		}
		// If an empty target dir was recreated during a partial recovery, replace it cleanly.
		var dstSt unix.Stat_t
		if err := unix.Fstatat(sbFD, d, &dstSt, unix.AT_SYMLINK_NOFOLLOW); err == nil {
			if err := removeTreeAtFD(sbFD, d); err != nil {
				return fmt.Errorf("clear existing %s before trash restore: %w", d, err)
			}
		}
		if err := unix.Renameat2(trashFD, d, sbFD, d, unix.RENAME_NOREPLACE); err != nil {
			return fmt.Errorf("restore %s from trash: %w", d, err)
		}
	}
	_ = unix.Fsync(sbFD)
	if err := removeTreeAtFD(sbFD, trashName); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

func removeSubdirRooted(sbDir, subName string) error {
	if subName == "" || subName == "." || subName == ".." || strings.Contains(subName, "/") {
		return fmt.Errorf("invalid subdir name %q", subName)
	}
	sbFD, err := openSandboxRootFD(sbDir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	defer func() { _ = unix.Close(sbFD) }()
	return removeTreeAtFD(sbFD, subName)
}

func removeTreeAtFD(parentFD int, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return unix.Unlinkat(parentFD, name, 0)
	}
	dirFD, err := openat2Dir(parentFD, name)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	f := os.NewFile(uintptr(dirFD), name)
	entries, readErr := f.ReadDir(-1)
	if readErr != nil {
		_ = f.Close()
		return readErr
	}
	for _, entry := range entries {
		if entry.Name() == "." || entry.Name() == ".." {
			continue
		}
		if err := removeTreeAtFD(dirFD, entry.Name()); err != nil {
			_ = f.Close()
			return err
		}
	}
	_ = f.Close()
	return unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}

func ensureSubdirsRooted(sbDir string, subdirs []string, uidBase, homeUID uint32) error {
	sbFD, err := openSandboxRootFD(sbDir)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(sbFD) }()

	isRoot := os.Geteuid() == 0
	for _, sub := range subdirs {
		if mkErr := unix.Mkdirat(sbFD, sub, 0o755); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return mkErr
		}
		if isRoot && uidBase > 0 {
			fd, oErr := openat2Dir(sbFD, sub)
			if oErr == nil {
				uid := int(uidBase)
				gid := int(uidBase)
				if sub == "home" && homeUID > 0 {
					uid += int(homeUID)
					gid += int(homeUID)
				}
				_ = unix.Fchown(fd, uid, gid)
				_ = unix.Close(fd)
			}
		}
	}
	return nil
}

type fileExtentsVerifierFn func(ctx context.Context, f *os.File, fileSize int64, expected []manifest.Extent) (bool, error)

func isScopeTreeCurrentRooted(
	ctx context.Context,
	sbDir string,
	scope manifest.ScopeKind,
	ckptCreatedAtNs int64,
	indexRows map[string]snapshot.FileIndexRecord,
) (bool, string, error) {
	sub := "home"
	if scope == manifest.ScopeSystem {
		sub = "upper"
	}
	sbFD, err := openSandboxRootFD(sbDir)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, "sandbox directory missing", nil
		}
		return false, "", err
	}
	defer func() { _ = unix.Close(sbFD) }()

	rootFD, err := openat2Dir(sbFD, sub)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, sub + " directory missing", nil
		}
		return false, "", err
	}
	defer func() { _ = unix.Close(rootFD) }()
	return checkScopeTreeAtFD(ctx, rootFD, sub, scope, ckptCreatedAtNs, indexRows, true, nil)
}

func verifyScopeTreeInTrashRooted(
	ctx context.Context,
	sbDir, trashRel string,
	scope manifest.ScopeKind,
	ckptCreatedAtNs int64,
	indexRows map[string]snapshot.FileIndexRecord,
	verifyContent fileExtentsVerifierFn,
) (bool, string, error) {
	sub := "home"
	if scope == manifest.ScopeSystem {
		sub = "upper"
	}
	sbFD, err := openSandboxRootFD(sbDir)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = unix.Close(sbFD) }()

	trashFD, err := openat2Dir(sbFD, trashRel)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, fmt.Sprintf("trash directory %s missing", trashRel), nil
		}
		return false, "", err
	}
	defer func() { _ = unix.Close(trashFD) }()

	rootFD, err := openat2Dir(trashFD, sub)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			if len(indexRows) == 0 {
				return true, "", nil
			}
			return false, sub + " missing from trash directory", nil
		}
		return false, "", err
	}
	defer func() { _ = unix.Close(rootFD) }()

	// Move into trash via renameat2 bumps rootFD's own ctime; verify child entries and file anchors/hashes.
	return checkScopeTreeAtFD(ctx, rootFD, sub, scope, ckptCreatedAtNs, indexRows, false, verifyContent)
}

func checkScopeTreeAtFD(
	ctx context.Context,
	rootFD int,
	sub string,
	scope manifest.ScopeKind,
	ckptCreatedAtNs int64,
	indexRows map[string]snapshot.FileIndexRecord,
	checkRootCtime bool,
	verifyContent fileExtentsVerifierFn,
) (bool, string, error) {
	if checkRootCtime {
		var rootSt unix.Stat_t
		if err := unix.Fstat(rootFD, &rootSt); err != nil {
			return false, "", err
		}
		if rootCtime := timespecNs(rootSt.Ctim); rootCtime > ckptCreatedAtNs {
			return false, fmt.Sprintf("%s root ctime advanced (%d > %d)", sub, rootCtime, ckptCreatedAtNs), nil
		}
	}

	var excludes []string
	if scope == manifest.ScopeSystem {
		excludes = snapshot.DefaultSystemExcludes
	}
	seenFiles := make(map[string]struct{}, len(indexRows))

	type walkFrame struct {
		fd     int
		relDir string
	}
	dupRoot, err := unix.Dup(rootFD)
	if err != nil {
		return false, "", err
	}
	stack := []walkFrame{{fd: dupRoot, relDir: ""}}
	defer func() {
		for _, fr := range stack {
			_ = unix.Close(fr.fd)
		}
	}()

	for len(stack) > 0 {
		if ctx.Err() != nil {
			return false, "", ctx.Err()
		}
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		f := os.NewFile(uintptr(top.fd), top.relDir)
		entries, readErr := f.ReadDir(-1)
		if readErr != nil {
			_ = f.Close()
			return false, "", readErr
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

		for _, entry := range entries {
			name := entry.Name()
			if name == "." || name == ".." {
				continue
			}
			relPath := name
			if top.relDir != "" {
				relPath = top.relDir + "/" + name
			}
			if snapshot.MatchExclude(relPath, excludes) {
				continue
			}
			var st unix.Stat_t
			if err := unix.Fstatat(top.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				_ = f.Close()
				return false, fmt.Sprintf("stat %s failed: %v", relPath, err), nil
			}
			ctimeNs := timespecNs(st.Ctim)
			mtimeNs := timespecNs(st.Mtim)
			if st.Mode&unix.S_IFMT != unix.S_IFREG && ctimeNs > ckptCreatedAtNs {
				_ = f.Close()
				return false, fmt.Sprintf("path %s ctime changed since checkpoint", relPath), nil
			}
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				childFD, oErr := openat2Dir(top.fd, name)
				if oErr != nil {
					_ = f.Close()
					return false, fmt.Sprintf("open dir %s failed: %v", relPath, oErr), nil
				}
				stack = append(stack, walkFrame{fd: childFD, relDir: relPath})
			case unix.S_IFREG:
				rec, ok := indexRows[relPath]
				if !ok {
					_ = f.Close()
					return false, fmt.Sprintf("unindexed regular file %s", relPath), nil
				}
				anchorsMatch := st.Dev == rec.Dev && st.Ino == rec.Ino && st.Size == rec.Size && mtimeNs == rec.MtimeNs && ctimeNs == rec.CtimeNs
				if !anchorsMatch {
					if st.Size != rec.Size {
						_ = f.Close()
						return false, fmt.Sprintf("file %s size differs from checkpoint index (%d != %d)", relPath, st.Size, rec.Size), nil
					}
					if verifyContent == nil {
						_ = f.Close()
						return false, fmt.Sprintf("file %s anchors differ from checkpoint index", relPath), nil
					}
					matched, reason, vErr := verifyOpenFileExtentsAt(ctx, top.fd, name, relPath, &st, rec, verifyContent)
					if vErr != nil {
						_ = f.Close()
						return false, "", vErr
					}
					if !matched {
						_ = f.Close()
						return false, reason, nil
					}
				} else if ctimeNs > ckptCreatedAtNs {
					_ = f.Close()
					return false, fmt.Sprintf("path %s ctime changed since checkpoint", relPath), nil
				}
				seenFiles[relPath] = struct{}{}
			}
		}
		_ = f.Close()
	}

	if len(seenFiles) != len(indexRows) {
		return false, fmt.Sprintf("file count mismatch vs index (%d on disk != %d indexed)", len(seenFiles), len(indexRows)), nil
	}
	return true, "", nil
}

func verifyOpenFileExtentsAt(
	ctx context.Context,
	dirFD int,
	name, relPath string,
	expectSt *unix.Stat_t,
	rec snapshot.FileIndexRecord,
	verifyContent fileExtentsVerifierFn,
) (bool, string, error) {
	fd, err := unix.Openat2(dirFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return false, fmt.Sprintf("open %s for verification failed: %v", relPath, err), nil
	}
	file := os.NewFile(uintptr(fd), relPath)
	defer func() { _ = file.Close() }()

	if rawFD := file.Fd(); rawFD > uintptr(math.MaxInt) {
		return false, fmt.Sprintf("invalid descriptor for %s", relPath), nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, fmt.Sprintf("fstat %s failed: %v", relPath, err), nil
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != expectSt.Dev || st.Ino != expectSt.Ino || st.Size != rec.Size {
		return false, fmt.Sprintf("file %s changed during verification", relPath), nil
	}
	ok, err := verifyContent(ctx, file, st.Size, rec.Extents)
	if err != nil {
		return false, "", err
	}
	if !ok {
		return false, fmt.Sprintf("file %s content hash differs from checkpoint index", relPath), nil
	}
	return true, "", nil
}

func timespecNs(ts unix.Timespec) int64 {
	return ts.Sec*1_000_000_000 + ts.Nsec
}
