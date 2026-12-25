//go:build linux

package home

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.org/x/text/unicode/norm"

	"github.com/jklqw/strata/internal/sandbox"
)

const copyBufSize = 64 * 1024

type openedReadFile struct {
	File      *os.File
	Meta      FileMeta
	Stat      unix.Stat_t
	Offset    int64
	Length    int64
	TotalSize int64
	HasRange  bool
}

func openHomeRoot(sandboxesDir, sandboxID string) (int, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return -1, fmt.Errorf("%w: %w", ErrInvalidPath, err)
	}
	cleanRoot := filepath.Clean(sandboxesDir)
	if !filepath.IsAbs(cleanRoot) {
		return -1, fmt.Errorf("%w: sandboxes_dir must be absolute", ErrInvalidPath)
	}
	rootFD, err := unix.Open(cleanRoot, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, ErrNotFound
		}
		return -1, err
	}
	defer func() { _ = unix.Close(rootFD) }()

	sbFD, err := unix.Openat2(rootFD, sandboxID, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, mapHomeOpenErr(err)
	}
	defer func() { _ = unix.Close(sbFD) }()

	homeFD, err := unix.Openat2(sbFD, "home", &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return -1, mapHomeOpenErr(err)
	}
	return homeFD, nil
}

func mapHomeOpenErr(err error) error {
	switch {
	case errors.Is(err, unix.ENOENT):
		return ErrNotFound
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EXDEV), errors.Is(err, unix.ENXIO), errors.Is(err, unix.EOPNOTSUPP):
		return fmt.Errorf("%w: %w", ErrUnsupportedType, err)
	case errors.Is(err, unix.EISDIR):
		return ErrIsDir
	case errors.Is(err, unix.ENOTDIR):
		return ErrConflict
	case errors.Is(err, unix.ENOSPC), errors.Is(err, unix.EDQUOT):
		return fmt.Errorf("%w: %w", ErrQuotaExceeded, err)
	case errors.Is(err, unix.ENOTEMPTY):
		return ErrNotEmpty
	default:
		return err
	}
}

func openParentDir(homeFD int, parentSegs []string, createDirs bool, dirMode uint32, uid, gid int) (int, error) {
	curFD, err := unix.FcntlInt(uintptr(homeFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, seg := range parentSegs {
		created := false
		if createDirs {
			if mkErr := unix.Mkdirat(curFD, seg, dirMode); mkErr == nil {
				created = true
			} else if !errors.Is(mkErr, unix.EEXIST) {
				_ = unix.Close(curFD)
				return -1, mapHomeOpenErr(mkErr)
			}
		}
		nextFD, openErr := unix.Openat2(curFD, seg, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		_ = unix.Close(curFD)
		if openErr != nil {
			return -1, mapHomeOpenErr(openErr)
		}
		if created {
			_ = unix.Fchmod(nextFD, dirMode)
			if uid >= 0 && os.Geteuid() == 0 {
				if chErr := unix.Fchown(nextFD, uid, gid); chErr != nil {
					_ = unix.Close(nextFD)
					return -1, fmt.Errorf("fchown dir %q: %w", seg, chErr)
				}
			}
		}
		curFD = nextFD
	}
	return curFD, nil
}

func computeETag(st *unix.Stat_t) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d:%d:%d:%d:%d:%d",
		st.Size, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec, st.Ino)
	sum := h.Sum(nil)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}

func statChanged(a, b *unix.Stat_t) bool {
	return a.Ino != b.Ino ||
		a.Size != b.Size ||
		a.Mtim.Sec != b.Mtim.Sec ||
		a.Mtim.Nsec != b.Mtim.Nsec ||
		a.Ctim.Sec != b.Ctim.Sec ||
		a.Ctim.Nsec != b.Ctim.Nsec
}

func etagHeaderMatches(header, etag string) bool {
	h := strings.TrimSpace(header)
	if h == "" {
		return false
	}
	if h == "*" {
		return true
	}
	for _, part := range strings.Split(h, ",") {
		cand := strings.TrimSpace(part)
		cand = strings.TrimPrefix(cand, "W/")
		if cand == etag {
			return true
		}
		if len(cand) >= 2 && cand[0] != '"' && `"`+cand+`"` == etag {
			return true
		}
	}
	return false
}

func statToMeta(relPath string, st *unix.Stat_t) FileMeta {
	return FileMeta{
		Path:      relPath,
		Size:      st.Size,
		Mode:      fmt.Sprintf("%04o", st.Mode&0o777),
		MTime:     time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
		ETag:      computeETag(st),
		UID:       int(st.Uid),
		GID:       int(st.Gid),
		NLink:     uint64(st.Nlink), //nolint:unconvert // uint32 on linux/arm64, uint64 on linux/amd64
		Hardlinks: st.Nlink > 1,
	}
}

func entryTypeFromMode(mode uint32) EntryType {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return EntryFile
	case unix.S_IFDIR:
		return EntryDir
	case unix.S_IFLNK:
		return EntrySymlink
	case unix.S_IFIFO:
		return EntryFIFO
	case unix.S_IFSOCK:
		return EntrySocket
	case unix.S_IFCHR:
		return EntryChar
	case unix.S_IFBLK:
		return EntryBlock
	default:
		return EntryUnknown
	}
}

func statToTreeEntry(parentFD int, name, relPath string, st *unix.Stat_t, nfcCollision bool) TreeEntry {
	typ := entryTypeFromMode(st.Mode)
	ent := TreeEntry{
		Path:  relPath,
		Name:  name,
		Type:  typ,
		Size:  st.Size,
		Mode:  fmt.Sprintf("%04o", st.Mode&0o777),
		MTime: time.Unix(st.Mtim.Sec, st.Mtim.Nsec).UTC(),
	}
	if typ == EntryFile {
		ent.ETag = computeETag(st)
	}
	if !utf8.ValidString(relPath) {
		ent.RawPathBase64 = base64.StdEncoding.EncodeToString([]byte(relPath))
		ent.Flags = append(ent.Flags, "invalid_utf8")
	}
	if strings.ContainsAny(name, "\n\r") {
		ent.Flags = append(ent.Flags, "contains_newline")
	}
	if nfcCollision {
		ent.Flags = append(ent.Flags, "nfc_nfd_collision")
	}
	if st.Nlink > 1 && typ == EntryFile {
		ent.Flags = append(ent.Flags, "hardlink")
	}
	switch typ {
	case EntrySymlink:
		buf := make([]byte, 4096)
		n, err := unix.Readlinkat(parentFD, name, buf)
		if err == nil {
			target := string(buf[:n])
			ent.SymlinkTarget = target
			if !utf8.ValidString(target) {
				ent.SymlinkTargetBase64 = base64.StdEncoding.EncodeToString(buf[:n])
				ent.Flags = append(ent.Flags, "invalid_utf8_target")
			}
		}
	case EntryFIFO, EntrySocket, EntryChar, EntryBlock, EntryUnknown:
		ent.Unsupported = true
		ent.Flags = append(ent.Flags, "unsupported_special")
	}
	return ent
}

func openReadFileLinux(sandboxesDir, sandboxID string, segs []string, relPath, rangeHeader, ifNoneMatch string, maxFileBytes int64) (*openedReadFile, bool, error) {
	homeFD, err := openHomeRoot(sandboxesDir, sandboxID)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = unix.Close(homeFD) }()

	parentFD, err := openParentDir(homeFD, segs[:len(segs)-1], false, 0, -1, -1)
	if err != nil {
		return nil, false, err
	}
	leaf := segs[len(segs)-1]

	// O_NONBLOCK | O_NOFOLLOW | O_NOCTTY prevents blocking on FIFOs or opening special devices/symlinks.
	fd, err := unix.Openat2(parentFD, leaf, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_NOCTTY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	_ = unix.Close(parentFD)
	if err != nil {
		return nil, false, mapHomeOpenErr(err)
	}

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, false, err
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		typ := entryTypeFromMode(st.Mode)
		_ = unix.Close(fd)
		if typ == EntryDir {
			return nil, false, ErrIsDir
		}
		return nil, false, fmt.Errorf("%w: cannot read %s entry", ErrUnsupportedType, typ)
	}

	meta := statToMeta(relPath, &st)
	if ifNoneMatch != "" && etagHeaderMatches(ifNoneMatch, meta.ETag) {
		_ = unix.Close(fd)
		return &openedReadFile{Meta: meta, TotalSize: st.Size}, true, nil
	}

	offset, length, hasRange, err := ParseByteRange(rangeHeader, st.Size)
	if err != nil {
		_ = unix.Close(fd)
		return &openedReadFile{TotalSize: st.Size}, false, err
	}
	if maxFileBytes > 0 && length > maxFileBytes {
		_ = unix.Close(fd)
		return nil, false, fmt.Errorf("%w: response size %d exceeds max_file_bytes %d", ErrPayloadTooLarge, length, maxFileBytes)
	}

	return &openedReadFile{
		File:      os.NewFile(uintptr(fd), leaf),
		Meta:      meta,
		Stat:      st,
		Offset:    offset,
		Length:    length,
		TotalSize: st.Size,
		HasRange:  hasRange,
	}, false, nil
}

func modifiedDuringRead(rf *openedReadFile, nCopied int64) bool {
	if rf == nil || rf.File == nil {
		return false
	}
	if !rf.HasRange && nCopied != rf.TotalSize {
		return true
	}
	var after unix.Stat_t
	if err := unix.Fstat(int(rf.File.Fd()), &after); err != nil {
		return true
	}
	return statChanged(&rf.Stat, &after)
}

func randomTempName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return TempPrefix + hex.EncodeToString(b[:]), nil
}

func writeFileLinux(sandboxesDir, sandboxID string, segs []string, relPath string, uid, gid int, body io.Reader, opts PutOptions, maxFileBytes int64) (FileMeta, error) {
	homeFD, err := openHomeRoot(sandboxesDir, sandboxID)
	if err != nil {
		return FileMeta{}, err
	}
	defer func() { _ = unix.Close(homeFD) }()

	parentFD, err := openParentDir(homeFD, segs[:len(segs)-1], opts.Mkdirs, 0o755, uid, gid)
	if err != nil {
		return FileMeta{}, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	leaf := segs[len(segs)-1]
	var existedBefore bool
	var existingSt unix.Stat_t
	err = unix.Fstatat(parentFD, leaf, &existingSt, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case err == nil:
		existedBefore = true
		typ := entryTypeFromMode(existingSt.Mode)
		if typ == EntryDir {
			return FileMeta{}, ErrIsDir
		}
		if typ != EntryFile {
			return FileMeta{}, fmt.Errorf("%w: existing entry is %s", ErrUnsupportedType, typ)
		}
		if opts.IfNoneMatch == "*" {
			return FileMeta{}, ErrPreconditionFailed
		}
		if opts.IfMatch != "" && !etagHeaderMatches(opts.IfMatch, computeETag(&existingSt)) {
			return FileMeta{}, ErrPreconditionFailed
		}
	case errors.Is(err, unix.ENOENT):
		if opts.IfMatch != "" {
			return FileMeta{}, ErrPreconditionFailed
		}
	default:
		return FileMeta{}, mapHomeOpenErr(err)
	}

	tmpName, err := randomTempName()
	if err != nil {
		return FileMeta{}, err
	}
	tmpFD, err := unix.Openat2(parentFD, tmpName, &unix.OpenHow{
		Flags:   unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL | unix.O_CLOEXEC,
		Mode:    0o600,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return FileMeta{}, mapHomeOpenErr(err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	if uid >= 0 && os.Geteuid() == 0 {
		if chErr := unix.Fchown(tmpFD, uid, gid); chErr != nil {
			_ = unix.Close(tmpFD)
			return FileMeta{}, mapHomeOpenErr(chErr)
		}
	}

	tmpFile := os.NewFile(uintptr(tmpFD), tmpName)
	buf := make([]byte, copyBufSize)
	var written int64
	var copyErr error
	for {
		n, rErr := body.Read(buf)
		if n > 0 {
			written += int64(n)
			if maxFileBytes > 0 && written > maxFileBytes {
				copyErr = fmt.Errorf("%w: upload exceeds max_file_bytes %d", ErrPayloadTooLarge, maxFileBytes)
				break
			}
			if _, wErr := tmpFile.Write(buf[:n]); wErr != nil {
				copyErr = mapHomeOpenErr(wErr)
				break
			}
		}
		if rErr != nil {
			if !errors.Is(rErr, io.EOF) {
				var maxBytesErr *http.MaxBytesError
				if errors.As(rErr, &maxBytesErr) {
					copyErr = fmt.Errorf("%w: upload exceeds limit", ErrPayloadTooLarge)
				} else {
					copyErr = rErr
				}
			}
			break
		}
	}
	if copyErr != nil {
		_ = tmpFile.Close()
		return FileMeta{}, copyErr
	}

	finalMode := uint32(0o644)
	if opts.HasMode {
		finalMode = opts.Mode & 0o777
	} else if existedBefore {
		finalMode = existingSt.Mode & 0o777
	}
	if chErr := unix.Fchmod(int(tmpFile.Fd()), finalMode); chErr != nil {
		_ = tmpFile.Close()
		return FileMeta{}, mapHomeOpenErr(chErr)
	}
	if cErr := tmpFile.Close(); cErr != nil {
		return FileMeta{}, mapHomeOpenErr(cErr)
	}

	// Re-check If-Match right before atomic rename to narrow overwrite window.
	if opts.IfMatch != "" {
		var reSt unix.Stat_t
		if err := unix.Fstatat(parentFD, leaf, &reSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				return FileMeta{}, ErrPreconditionFailed
			}
			return FileMeta{}, mapHomeOpenErr(err)
		}
		if !etagHeaderMatches(opts.IfMatch, computeETag(&reSt)) {
			return FileMeta{}, ErrPreconditionFailed
		}
	}

	var renameFlags uint
	if opts.IfNoneMatch == "*" {
		renameFlags = unix.RENAME_NOREPLACE
	}
	if err := unix.Renameat2(parentFD, tmpName, parentFD, leaf, renameFlags); err != nil {
		if errors.Is(err, unix.EEXIST) && opts.IfNoneMatch == "*" {
			return FileMeta{}, ErrPreconditionFailed
		}
		return FileMeta{}, mapHomeOpenErr(err)
	}
	committed = true

	var finalSt unix.Stat_t
	if err := unix.Fstatat(parentFD, leaf, &finalSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return FileMeta{}, mapHomeOpenErr(err)
	}
	meta := statToMeta(relPath, &finalSt)
	meta.Created = !existedBefore
	return meta, nil
}

func deletePathLinux(sandboxesDir, sandboxID string, segs []string, relPath string, recursive bool, maxDepth, maxEntries int) (DeleteResult, error) {
	homeFD, err := openHomeRoot(sandboxesDir, sandboxID)
	if err != nil {
		return DeleteResult{}, err
	}
	defer func() { _ = unix.Close(homeFD) }()

	parentFD, err := openParentDir(homeFD, segs[:len(segs)-1], false, 0, -1, -1)
	if err != nil {
		return DeleteResult{}, err
	}
	defer func() { _ = unix.Close(parentFD) }()

	leaf := segs[len(segs)-1]
	var st unix.Stat_t
	if err := unix.Fstatat(parentFD, leaf, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return DeleteResult{}, mapHomeOpenErr(err)
	}

	if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
		if err := unix.Unlinkat(parentFD, leaf, 0); err != nil {
			return DeleteResult{}, mapHomeOpenErr(err)
		}
		return DeleteResult{Path: relPath, Deleted: true, EntriesDeleted: 1}, nil
	}

	if !recursive {
		if err := unix.Unlinkat(parentFD, leaf, unix.AT_REMOVEDIR); err != nil {
			if errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EEXIST) {
				return DeleteResult{}, ErrNotEmpty
			}
			return DeleteResult{}, mapHomeOpenErr(err)
		}
		return DeleteResult{Path: relPath, Deleted: true, EntriesDeleted: 1}, nil
	}

	subFD, err := unix.Openat2(parentFD, leaf, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return DeleteResult{}, mapHomeOpenErr(err)
	}
	deleted := 0
	recErr := deleteDirContentsFD(subFD, len(segs), maxDepth, maxEntries, &deleted)
	_ = unix.Close(subFD)
	if recErr != nil {
		return DeleteResult{}, recErr
	}
	if err := unix.Unlinkat(parentFD, leaf, unix.AT_REMOVEDIR); err != nil {
		return DeleteResult{}, mapHomeOpenErr(err)
	}
	deleted++
	return DeleteResult{Path: relPath, Deleted: true, EntriesDeleted: deleted}, nil
}

func deleteDirContentsFD(dirFD, depth, maxDepth, maxEntries int, deleted *int) error {
	if depth > maxDepth {
		return fmt.Errorf("%w: delete depth exceeds %d", ErrPayloadTooLarge, maxDepth)
	}
	names, err := readDirNamesDup(dirFD)
	if err != nil {
		return err
	}
	for _, name := range names {
		if maxEntries > 0 && *deleted >= maxEntries {
			return fmt.Errorf("%w: recursive delete exceeds %d entries", ErrPayloadTooLarge, maxEntries)
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return mapHomeOpenErr(err)
		}
		if (st.Mode & unix.S_IFMT) == unix.S_IFDIR {
			subFD, openErr := unix.Openat2(dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if openErr != nil {
				if errors.Is(openErr, unix.ENOENT) {
					continue
				}
				return mapHomeOpenErr(openErr)
			}
			recErr := deleteDirContentsFD(subFD, depth+1, maxDepth, maxEntries, deleted)
			_ = unix.Close(subFD)
			if recErr != nil {
				return recErr
			}
			if err := unix.Unlinkat(dirFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
				return mapHomeOpenErr(err)
			}
			*deleted++
			continue
		}
		if err := unix.Unlinkat(dirFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return mapHomeOpenErr(err)
		}
		*deleted++
	}
	return nil
}

func movePathLinux(sandboxesDir, sandboxID string, srcSegs []string, srcRel string, dstSegs []string, dstRel string, uid, gid int, req MoveRequest) (MoveResponse, error) {
	if srcRel == dstRel || strings.HasPrefix(dstRel, srcRel+"/") {
		return MoveResponse{}, fmt.Errorf("%w: cannot move a path into itself", ErrInvalidPath)
	}
	homeFD, err := openHomeRoot(sandboxesDir, sandboxID)
	if err != nil {
		return MoveResponse{}, err
	}
	defer func() { _ = unix.Close(homeFD) }()

	srcParentFD, err := openParentDir(homeFD, srcSegs[:len(srcSegs)-1], false, 0, -1, -1)
	if err != nil {
		return MoveResponse{}, err
	}
	defer func() { _ = unix.Close(srcParentFD) }()

	srcLeaf := srcSegs[len(srcSegs)-1]
	var srcSt unix.Stat_t
	if err := unix.Fstatat(srcParentFD, srcLeaf, &srcSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return MoveResponse{}, mapHomeOpenErr(err)
	}

	dstParentFD, err := openParentDir(homeFD, dstSegs[:len(dstSegs)-1], req.Mkdirs, 0o755, uid, gid)
	if err != nil {
		return MoveResponse{}, err
	}
	defer func() { _ = unix.Close(dstParentFD) }()

	dstLeaf := dstSegs[len(dstSegs)-1]
	var flags uint
	if !req.Overwrite {
		flags = unix.RENAME_NOREPLACE
	}
	if err := unix.Renameat2(srcParentFD, srcLeaf, dstParentFD, dstLeaf, flags); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return MoveResponse{}, fmt.Errorf("%w: destination exists", ErrConflict)
		}
		if errors.Is(err, unix.EINVAL) {
			return MoveResponse{}, fmt.Errorf("%w: invalid move target", ErrInvalidPath)
		}
		if errors.Is(err, unix.ENOTEMPTY) || errors.Is(err, unix.EISDIR) || errors.Is(err, unix.ENOTDIR) {
			return MoveResponse{}, fmt.Errorf("%w: %w", ErrConflict, err)
		}
		return MoveResponse{}, mapHomeOpenErr(err)
	}

	var dstSt unix.Stat_t
	if err := unix.Fstatat(dstParentFD, dstLeaf, &dstSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return MoveResponse{}, mapHomeOpenErr(err)
	}
	return MoveResponse{
		From:  srcRel,
		To:    dstRel,
		Entry: statToTreeEntry(dstParentFD, dstLeaf, dstRel, &dstSt, false),
	}, nil
}

func readDirNamesDup(dirFD int) ([]string, error) {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(dupFD), ".")
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		return nil, mapHomeOpenErr(err)
	}
	return names, nil
}

func listTreeLinux(sandboxesDir, sandboxID string, prefixSegs []string, prefixRel string, cursorSegs []string, limit, maxDepth int, recursive bool) (TreeResponse, error) {
	homeFD, err := openHomeRoot(sandboxesDir, sandboxID)
	if err != nil {
		return TreeResponse{}, err
	}
	defer func() { _ = unix.Close(homeFD) }()

	startFD, err := openParentDir(homeFD, prefixSegs, false, 0, -1, -1)
	if err != nil {
		return TreeResponse{}, err
	}
	defer func() { _ = unix.Close(startFD) }()

	var relativeCursor []string
	if len(cursorSegs) > 0 {
		if len(prefixSegs) > 0 {
			if len(cursorSegs) <= len(prefixSegs) {
				// Cursor predates or matches prefix itself; scan from start of prefix.
				relativeCursor = nil
			} else {
				matchesPrefix := true
				for i := range prefixSegs {
					if cursorSegs[i] != prefixSegs[i] {
						matchesPrefix = false
						break
					}
				}
				if matchesPrefix {
					relativeCursor = cursorSegs[len(prefixSegs):]
				}
			}
		} else {
			relativeCursor = cursorSegs
		}
	}

	w := &treeWalker{
		limit:     limit,
		maxDepth:  maxDepth,
		recursive: recursive,
		entries:   make([]TreeEntry, 0, minInt(limit, 64)),
		warnSet:   make(map[string]struct{}),
	}
	if err := w.walkDir(startFD, prefixRel, 0, relativeCursor); err != nil {
		return TreeResponse{}, err
	}

	resp := TreeResponse{
		Entries:   w.entries,
		Truncated: w.truncated,
	}
	if len(w.warnSet) > 0 {
		resp.Warnings = make([]string, 0, len(w.warnSet))
		for k := range w.warnSet {
			resp.Warnings = append(resp.Warnings, k)
		}
		sort.Strings(resp.Warnings)
	}
	if w.hasMore && len(w.entries) > 0 {
		resp.Truncated = true
		resp.NextCursor = EncodeCursor(w.entries[len(w.entries)-1].Path)
	}
	return resp, nil
}

type treeWalker struct {
	limit     int
	maxDepth  int
	recursive bool
	entries   []TreeEntry
	hasMore   bool
	truncated bool
	warnSet   map[string]struct{}
}

func (w *treeWalker) walkDir(dirFD int, dirRel string, depth int, cursor []string) error {
	names, err := readDirNamesDup(dirFD)
	if err != nil {
		return err
	}
	filtered := names[:0]
	nfcCounts := make(map[string]int, len(names))
	for _, name := range names {
		if IsTempName(name) {
			continue
		}
		filtered = append(filtered, name)
		if utf8.ValidString(name) {
			nfcCounts[norm.NFC.String(name)]++
		}
	}
	sort.Strings(filtered)

	for _, name := range filtered {
		var childCursor []string
		skipEmit := false
		if len(cursor) > 0 {
			if name < cursor[0] {
				continue
			}
			if name == cursor[0] {
				skipEmit = true
				if len(cursor) > 1 {
					childCursor = cursor[1:]
				}
			}
		}

		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return mapHomeOpenErr(err)
		}

		rel := name
		if dirRel != "" {
			rel = dirRel + "/" + name
		}
		isDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR

		if !skipEmit {
			if len(w.entries) >= w.limit {
				w.hasMore = true
				return nil
			}
			nfcCol := utf8.ValidString(name) && nfcCounts[norm.NFC.String(name)] > 1
			ent := statToTreeEntry(dirFD, name, rel, &st, nfcCol)
			for _, f := range ent.Flags {
				w.warnSet[f] = struct{}{}
			}
			w.entries = append(w.entries, ent)
		}

		if isDir && w.recursive {
			if depth+1 >= w.maxDepth {
				w.warnSet["max_depth_reached"] = struct{}{}
				w.truncated = true
				continue
			}
			subFD, openErr := unix.Openat2(dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if openErr != nil {
				if errors.Is(openErr, unix.ENOENT) || errors.Is(openErr, unix.ELOOP) {
					continue
				}
				return mapHomeOpenErr(openErr)
			}
			walkErr := w.walkDir(subFD, rel, depth+1, childCursor)
			_ = unix.Close(subFD)
			if walkErr != nil {
				return walkErr
			}
			if w.hasMore {
				return nil
			}
		}
		// Only apply cursor to the first matching branch while resuming.
		cursor = nil
	}
	return nil
}

func cleanupTempFilesLinux(sandboxesDir, sandboxID string, maxDepth int) (int, error) {
	homeFD, err := openHomeRoot(sandboxesDir, sandboxID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return 0, nil
		}
		return 0, err
	}
	defer func() { _ = unix.Close(homeFD) }()
	removed := 0
	if err := cleanupTempDirFD(homeFD, 0, maxDepth, &removed); err != nil {
		return removed, err
	}
	return removed, nil
}

func cleanupTempDirFD(dirFD, depth, maxDepth int, removed *int) error {
	if depth >= maxDepth {
		return nil
	}
	names, err := readDirNamesDup(dirFD)
	if err != nil {
		return err
	}
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if IsTempName(name) && (st.Mode&unix.S_IFMT) == unix.S_IFREG {
			if unix.Unlinkat(dirFD, name, 0) == nil {
				*removed++
			}
			continue
		}
		if (st.Mode & unix.S_IFMT) == unix.S_IFDIR {
			subFD, err := unix.Openat2(dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if err != nil {
				continue
			}
			_ = cleanupTempDirFD(subFD, depth+1, maxDepth, removed)
			_ = unix.Close(subFD)
		}
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
