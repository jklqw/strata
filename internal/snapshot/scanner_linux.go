//go:build linux

package snapshot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
)

type devIno struct {
	dev uint64
	ino uint64
}

type pendingSubdir struct {
	prefixWithSlash []byte
	relPath         []byte
	dirFD           int
	depth           int
}

type frozenMetaNode struct {
	entry   manifest.Entry
	dev     uint64
	ino     uint64
	ctimeNs int64
}

// Scan traverses the sandbox's upper/ or home/ subtree via rooted openat2 descriptors,
// emits canonical manifest entries and encrypted data chunks, and computes incremental
// SQLite index updates.
func Scan(ctx context.Context, req *ScanRequest) (ScanStats, error) {
	var stats ScanStats
	excludes, err := validateScanRequest(req)
	if err != nil {
		return stats, err
	}
	if err := ctx.Err(); err != nil {
		return stats, err
	}

	logger := req.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	var cachedIndex map[string]FileIndexRecord
	if req.Index != nil {
		cachedIndex, err = req.Index.LoadAll(ctx, req.SandboxID, req.Kind)
		if err != nil {
			return stats, err
		}
	}

	sbFD, err := unix.Open(req.SandboxDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return stats, fmt.Errorf("snapshot: open sandbox dir: %w", err)
	}
	defer func() { _ = unix.Close(sbFD) }()

	rootFD, err := unix.Openat2(sbFD, req.TargetSubdir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return stats, fmt.Errorf("snapshot: open target subdir %q: %w", req.TargetSubdir, err)
	}
	defer func() { _ = unix.Close(rootFD) }()

	if req.SyncBeforeScan {
		if syncErr := unix.Syncfs(rootFD); syncErr != nil {
			return stats, fmt.Errorf("snapshot: syncfs %q: %w", req.TargetSubdir, syncErr)
		}
	}

	seenPaths := make(map[string]struct{}, len(cachedIndex))
	state := &scanState{
		req:       req,
		logger:    logger,
		excludes:  excludes,
		cached:    cachedIndex,
		seenPaths: seenPaths,
		hardlinks: make(map[devIno][]byte),
		limiter:   newIORateLimiter(req.MaxReadBPS),
		scratch:   make([]byte, req.Chunker.Config().MaxSize),
		stats:     &stats,
	}

	if req.Mode == ModeConsistent {
		if err := state.runConsistent(ctx, rootFD); err != nil {
			return stats, err
		}
	} else {
		if err := state.walkLive(ctx, rootFD, nil, 0); err != nil {
			return stats, err
		}
	}

	for oldPath := range cachedIndex {
		if _, ok := seenPaths[oldPath]; !ok {
			stats.IndexBatch.Deletes = append(stats.IndexBatch.Deletes, []byte(oldPath))
		}
	}
	return stats, nil
}

// SyncSubdir syncs the filesystem backing <sandboxDir>/<subdir> safely via openat2.
func SyncSubdir(sandboxDir, subdir string) error {
	sbFD, err := unix.Open(sandboxDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("snapshot: open sandbox dir: %w", err)
	}
	defer func() { _ = unix.Close(sbFD) }()

	targetFD, err := unix.Openat2(sbFD, subdir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return fmt.Errorf("snapshot: open subdir %q: %w", subdir, err)
	}
	defer func() { _ = unix.Close(targetFD) }()
	return unix.Syncfs(targetFD)
}

type scanState struct {
	req       *ScanRequest
	logger    *slog.Logger
	excludes  []string
	cached    map[string]FileIndexRecord
	seenPaths map[string]struct{}
	hardlinks map[devIno][]byte
	limiter   *ioRateLimiter
	scratch   []byte
	stats     *ScanStats
}

func (s *scanState) runConsistent(ctx context.Context, rootFD int) error {
	freezeCtx, cancel := context.WithTimeout(ctx, s.req.FreezeTimeout)
	err := s.req.Freezer.Freeze(freezeCtx, s.req.SandboxID)
	cancel()
	if err != nil {
		return fmt.Errorf("snapshot: freeze sandbox %s: %w", s.req.SandboxID, err)
	}

	thawed := false
	thawOnce := func() {
		if thawed {
			return
		}
		thawed = true
		thawCtx, tCancel := context.WithTimeout(context.WithoutCancel(ctx), s.req.FreezeTimeout)
		defer tCancel()
		if tErr := s.req.Freezer.Thaw(thawCtx, s.req.SandboxID); tErr != nil {
			s.logger.Error("snapshot: failed to thaw sandbox after consistent metadata scan",
				slog.String("sandbox_id", s.req.SandboxID),
				slog.String("error", tErr.Error()),
			)
		}
	}

	var nodes []frozenMetaNode
	func() {
		defer func() {
			if r := recover(); r != nil {
				thawOnce()
				panic(r)
			}
			thawOnce()
		}()
		err = s.collectMetadataTree(ctx, rootFD, nil, 0, &nodes)
	}()
	if err != nil {
		return err
	}

	// Thawed: read regular file payloads live with the retry rule and verify (dev, ino).
	for i := range nodes {
		if err := ctx.Err(); err != nil {
			return err
		}
		node := &nodes[i]
		if node.entry.Kind != manifest.KindFile {
			if err := s.emitNonFileNode(ctx, node); err != nil {
				return err
			}
			continue
		}

		// If this (dev, ino) was already emitted by an earlier regular file, emit hardlink.
		if firstPath, ok := s.hardlinks[devIno{dev: node.dev, ino: node.ino}]; ok {
			hl := node.entry
			hl.Kind = manifest.KindHardlink
			hl.Size = 0
			hl.Extents = nil
			hl.LinkTarget = append([]byte(nil), firstPath...)
			s.stats.Entries++
			if err := s.req.OnEntry(ctx, hl); err != nil {
				return err
			}
			continue
		}

		if err := s.processFileNodeByPath(ctx, rootFD, node); err != nil {
			return err
		}
	}
	return nil
}

func (s *scanState) emitNonFileNode(ctx context.Context, node *frozenMetaNode) error {
	s.stats.Entries++
	return s.req.OnEntry(ctx, node.entry)
}

func (s *scanState) collectMetadataTree(ctx context.Context, dirFD int, prefix []byte, depth int, out *[]frozenMetaNode) error {
	if depth > s.req.MaxDepth {
		return fmt.Errorf("%w: directory depth %d > %d", ErrLimitExceeded, depth, s.req.MaxDepth)
	}
	names, err := readSortedDirNames(dirFD)
	if err != nil {
		if depth > 0 && (errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist)) {
			return nil
		}
		return err
	}

	var pending []pendingSubdir
	defer func() {
		for _, p := range pending {
			_ = unix.Close(p.dirFD)
		}
	}()

	flushPendingBefore := func(curRel []byte) error {
		for len(pending) > 0 && bytes.Compare(pending[0].prefixWithSlash, curRel) < 0 {
			sub := pending[0]
			pending = pending[1:]
			subErr := s.collectMetadataTree(ctx, sub.dirFD, sub.relPath, sub.depth, out)
			_ = unix.Close(sub.dirFD)
			if subErr != nil {
				return subErr
			}
		}
		return nil
	}

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." || name == ".." {
			continue
		}
		relPath := joinRelBytes(prefix, name)
		if MatchExclude(string(relPath), s.excludes) {
			continue
		}
		if err := flushPendingBefore(relPath); err != nil {
			return err
		}
		if len(*out) >= s.req.MaxEntries {
			return fmt.Errorf("%w: entry count exceeds %d", ErrLimitExceeded, s.req.MaxEntries)
		}

		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return fmt.Errorf("snapshot: fstatat %q: %w", relPath, err)
		}

		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if depth+1 > s.req.MaxDepth {
				return fmt.Errorf("%w: directory depth %d > %d", ErrLimitExceeded, depth+1, s.req.MaxDepth)
			}
			childFD, err := unix.Openat2(dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
					s.recordAnomaly(ctx, "symlink_race_dir", relPath, err.Error())
					continue
				}
				return fmt.Errorf("snapshot: openat2 dir %q: %w", relPath, err)
			}
			var fst unix.Stat_t
			if fErr := unix.Fstat(childFD, &fst); fErr != nil || fst.Dev != st.Dev || fst.Ino != st.Ino {
				_ = unix.Close(childFD)
				s.recordAnomaly(ctx, "dir_swapped", relPath, "directory inode changed during open")
				continue
			}
			entry, ok := s.buildEntryMeta(ctx, childFD, manifest.KindDir, relPath, &fst, nil)
			if !ok {
				_ = unix.Close(childFD)
				continue
			}
			*out = append(*out, frozenMetaNode{entry: entry, dev: fst.Dev, ino: fst.Ino, ctimeNs: timespecNs(fst.Ctim)})
			withSlash := make([]byte, len(relPath)+1)
			copy(withSlash, relPath)
			withSlash[len(relPath)] = '/'
			pending = append(pending, pendingSubdir{
				prefixWithSlash: withSlash,
				relPath:         relPath,
				dirFD:           childFD,
				depth:           depth + 1,
			})
			sort.Slice(pending, func(i, j int) bool {
				return bytes.Compare(pending[i].prefixWithSlash, pending[j].prefixWithSlash) < 0
			})

		case unix.S_IFLNK:
			target, err := readlinkatBytes(dirFD, name)
			if err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				return fmt.Errorf("snapshot: readlinkat %q: %w", relPath, err)
			}
			entry, ok := s.buildEntryMeta(ctx, -1, manifest.KindSymlink, relPath, &st, target)
			if ok {
				*out = append(*out, frozenMetaNode{entry: entry, dev: st.Dev, ino: st.Ino, ctimeNs: timespecNs(st.Ctim)})
			}

		case unix.S_IFCHR:
			if s.req.Kind == manifest.ScopeSystem && unix.Major(st.Rdev) == 0 && unix.Minor(st.Rdev) == 0 {
				*out = append(*out, frozenMetaNode{
					entry: manifest.Entry{
						Path:    relPath,
						Kind:    manifest.KindWhiteout,
						MtimeNs: timespecNs(st.Mtim),
					},
				})
				continue
			}
			s.recordAnomaly(ctx, "unsafe_device_node", relPath, fmt.Sprintf("char device %d:%d skipped", unix.Major(st.Rdev), unix.Minor(st.Rdev)))

		case unix.S_IFBLK:
			s.recordAnomaly(ctx, "unsafe_device_node", relPath, fmt.Sprintf("block device %d:%d skipped", unix.Major(st.Rdev), unix.Minor(st.Rdev)))
		case unix.S_IFIFO:
			s.recordAnomaly(ctx, "unsafe_fifo", relPath, "FIFO skipped")
		case unix.S_IFSOCK:
			s.recordAnomaly(ctx, "unsafe_socket", relPath, "socket skipped")

		case unix.S_IFREG:
			entry, ok := s.buildEntryMeta(ctx, -1, manifest.KindFile, relPath, &st, nil)
			if ok {
				*out = append(*out, frozenMetaNode{entry: entry, dev: st.Dev, ino: st.Ino, ctimeNs: timespecNs(st.Ctim)})
			}
		}
	}

	return flushPendingBefore([]byte{0xff})
}

func (s *scanState) walkLive(ctx context.Context, dirFD int, prefix []byte, depth int) error {
	if depth > s.req.MaxDepth {
		return fmt.Errorf("%w: directory depth %d > %d", ErrLimitExceeded, depth, s.req.MaxDepth)
	}
	names, err := readSortedDirNames(dirFD)
	if err != nil {
		if depth > 0 && (errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrNotExist)) {
			return nil
		}
		return err
	}

	var pending []pendingSubdir
	defer func() {
		for _, p := range pending {
			_ = unix.Close(p.dirFD)
		}
	}()

	flushPendingBefore := func(curRel []byte) error {
		for len(pending) > 0 && bytes.Compare(pending[0].prefixWithSlash, curRel) < 0 {
			sub := pending[0]
			pending = pending[1:]
			subErr := s.walkLive(ctx, sub.dirFD, sub.relPath, sub.depth)
			_ = unix.Close(sub.dirFD)
			if subErr != nil {
				return subErr
			}
		}
		return nil
	}

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." || name == ".." {
			continue
		}
		relPath := joinRelBytes(prefix, name)
		if MatchExclude(string(relPath), s.excludes) {
			continue
		}
		if err := flushPendingBefore(relPath); err != nil {
			return err
		}
		if int(s.stats.Entries) >= s.req.MaxEntries { //nolint:gosec // MaxEntries positive int
			return fmt.Errorf("%w: entry count exceeds %d", ErrLimitExceeded, s.req.MaxEntries)
		}

		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return fmt.Errorf("snapshot: fstatat %q: %w", relPath, err)
		}

		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if depth+1 > s.req.MaxDepth {
				return fmt.Errorf("%w: directory depth %d > %d", ErrLimitExceeded, depth+1, s.req.MaxDepth)
			}
			childFD, err := unix.Openat2(dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
					s.recordAnomaly(ctx, "symlink_race_dir", relPath, err.Error())
					continue
				}
				return fmt.Errorf("snapshot: openat2 dir %q: %w", relPath, err)
			}
			var fst unix.Stat_t
			if fErr := unix.Fstat(childFD, &fst); fErr != nil || fst.Dev != st.Dev || fst.Ino != st.Ino {
				_ = unix.Close(childFD)
				s.recordAnomaly(ctx, "dir_swapped", relPath, "directory inode changed during open")
				continue
			}
			entry, ok := s.buildEntryMeta(ctx, childFD, manifest.KindDir, relPath, &fst, nil)
			if !ok {
				_ = unix.Close(childFD)
				continue
			}
			s.stats.Entries++
			if err := s.req.OnEntry(ctx, entry); err != nil {
				_ = unix.Close(childFD)
				return err
			}
			withSlash := make([]byte, len(relPath)+1)
			copy(withSlash, relPath)
			withSlash[len(relPath)] = '/'
			pending = append(pending, pendingSubdir{
				prefixWithSlash: withSlash,
				relPath:         relPath,
				dirFD:           childFD,
				depth:           depth + 1,
			})
			sort.Slice(pending, func(i, j int) bool {
				return bytes.Compare(pending[i].prefixWithSlash, pending[j].prefixWithSlash) < 0
			})

		case unix.S_IFLNK:
			target, err := readlinkatBytes(dirFD, name)
			if err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				return fmt.Errorf("snapshot: readlinkat %q: %w", relPath, err)
			}
			entry, ok := s.buildEntryMeta(ctx, -1, manifest.KindSymlink, relPath, &st, target)
			if !ok {
				continue
			}
			s.stats.Entries++
			if err := s.req.OnEntry(ctx, entry); err != nil {
				return err
			}

		case unix.S_IFCHR:
			if s.req.Kind == manifest.ScopeSystem && unix.Major(st.Rdev) == 0 && unix.Minor(st.Rdev) == 0 {
				s.stats.Entries++
				if err := s.req.OnEntry(ctx, manifest.Entry{
					Path:    relPath,
					Kind:    manifest.KindWhiteout,
					MtimeNs: timespecNs(st.Mtim),
				}); err != nil {
					return err
				}
				continue
			}
			s.recordAnomaly(ctx, "unsafe_device_node", relPath, fmt.Sprintf("char device %d:%d skipped", unix.Major(st.Rdev), unix.Minor(st.Rdev)))

		case unix.S_IFBLK:
			s.recordAnomaly(ctx, "unsafe_device_node", relPath, fmt.Sprintf("block device %d:%d skipped", unix.Major(st.Rdev), unix.Minor(st.Rdev)))
		case unix.S_IFIFO:
			s.recordAnomaly(ctx, "unsafe_fifo", relPath, "FIFO skipped")
		case unix.S_IFSOCK:
			s.recordAnomaly(ctx, "unsafe_socket", relPath, "socket skipped")

		case unix.S_IFREG:
			if err := s.processLiveRegFile(ctx, dirFD, name, relPath, &st); err != nil {
				return err
			}
		}
	}

	return flushPendingBefore([]byte{0xff})
}

func (s *scanState) processLiveRegFile(ctx context.Context, dirFD int, name string, relPath []byte, st *unix.Stat_t) error {
	if firstPath, ok := s.hardlinks[devIno{dev: st.Dev, ino: st.Ino}]; ok {
		entry, okMeta := s.buildEntryMeta(ctx, -1, manifest.KindHardlink, relPath, st, firstPath)
		if !okMeta {
			return nil
		}
		s.stats.Entries++
		return s.req.OnEntry(ctx, entry)
	}

	fd, err := unix.Openat2(dirFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_NOCTTY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if errors.Is(err, unix.ELOOP) {
			s.recordAnomaly(ctx, "symlink_race_file", relPath, err.Error())
			return nil
		}
		return fmt.Errorf("snapshot: openat2 file %q: %w", relPath, err)
	}
	defer func() { _ = unix.Close(fd) }()

	return s.processOpenRegFD(ctx, fd, relPath, st, devIno{dev: st.Dev, ino: st.Ino})
}

func (s *scanState) processFileNodeByPath(ctx context.Context, rootFD int, node *frozenMetaNode) error {
	relStr := string(node.entry.Path)
	fd, err := unix.Openat2(rootFD, relStr, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_NOCTTY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			s.recordAnomaly(ctx, "symlink_race_file", node.entry.Path, err.Error())
			return nil
		}
		return fmt.Errorf("snapshot: openat2 frozen file %q: %w", relStr, err)
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("snapshot: fstat %q: %w", relStr, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev != node.dev || st.Ino != node.ino {
		s.recordAnomaly(ctx, "file_replaced_after_thaw", node.entry.Path, "file identity changed after freeze")
		return nil
	}
	return s.processOpenRegFD(ctx, fd, node.entry.Path, &st, devIno{dev: node.dev, ino: node.ino})
}

func (s *scanState) processOpenRegFD(ctx context.Context, fd int, relPath []byte, expect *unix.Stat_t, key devIno) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("snapshot: fstat %q: %w", relPath, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		s.recordAnomaly(ctx, "non_regular_swap", relPath, "file changed to non-regular type during open")
		return nil
	}
	if st.Dev != expect.Dev || st.Ino != expect.Ino {
		s.recordAnomaly(ctx, "inode_race", relPath, "inode changed during open")
		return nil
	}

	if int64(s.stats.TotalBytes)+st.Size > s.req.MaxTotalBytes { //nolint:gosec // TotalBytes bounded <= MaxTotalBytes
		return fmt.Errorf("%w: total scanned bytes exceed %d", ErrLimitExceeded, s.req.MaxTotalBytes)
	}

	entry, ok := s.buildEntryMeta(ctx, fd, manifest.KindFile, relPath, &st, nil)
	if !ok {
		return nil
	}

	s.seenPaths[string(relPath)] = struct{}{}
	mtimeNs := timespecNs(st.Mtim)
	ctimeNs := timespecNs(st.Ctim)

	// Check local file index trust anchors: (dev, ino, size, mtime_ns, ctime_ns).
	if cached, found := s.cached[string(relPath)]; found &&
		!s.req.ForceRehash &&
		cached.Dev == st.Dev &&
		cached.Ino == st.Ino &&
		cached.Size == st.Size &&
		cached.MtimeNs == mtimeNs &&
		cached.CtimeNs == ctimeNs {
		if !s.req.FullVerify {
			entry.Extents = cached.Extents
			s.stats.Files++
			s.stats.IndexHits++
			s.stats.Entries++
			s.stats.TotalBytes += uint64(entry.Size) //nolint:gosec // Size >= 0
			s.hardlinks[key] = append([]byte(nil), relPath...)
			return s.req.OnEntry(ctx, entry)
		}
		// FullVerify mode: re-hash live bytes and check against cached extents.
		extents, volatile, postSt, err := s.readAndChunkWithRetries(ctx, fd, relPath, &st)
		if err != nil {
			return err
		}
		if !extentsEqual(extents, cached.Extents) {
			s.recordAnomaly(ctx, "full_verify_mismatch", relPath, "live file data differed from cached index despite matching stat metadata")
		}
		return s.finishScannedFile(ctx, entry, extents, volatile, &postSt, key)
	}

	s.stats.IndexMisses++
	extents, volatile, postSt, err := s.readAndChunkWithRetries(ctx, fd, relPath, &st)
	if err != nil {
		return err
	}
	return s.finishScannedFile(ctx, entry, extents, volatile, &postSt, key)
}

func (s *scanState) finishScannedFile(
	ctx context.Context,
	entry manifest.Entry,
	extents []manifest.Extent,
	volatile bool,
	postSt *unix.Stat_t,
	key devIno,
) error {
	var totalSize int64
	for _, ext := range extents {
		totalSize += ext.Length
	}
	entry.Size = totalSize
	entry.MtimeNs = timespecNs(postSt.Mtim)
	entry.Volatile = volatile
	entry.Extents = extents

	if volatile {
		s.stats.VolatileFiles++
	} else {
		s.stats.IndexBatch.Upserts = append(s.stats.IndexBatch.Upserts, FileIndexRecord{
			Path:    append([]byte(nil), entry.Path...),
			Dev:     postSt.Dev,
			Ino:     postSt.Ino,
			Size:    entry.Size,
			MtimeNs: entry.MtimeNs,
			CtimeNs: timespecNs(postSt.Ctim),
			Extents: extents,
		})
	}

	s.stats.Files++
	s.stats.Entries++
	s.stats.TotalBytes += uint64(entry.Size) //nolint:gosec // Size >= 0
	s.hardlinks[key] = append([]byte(nil), entry.Path...)
	return s.req.OnEntry(ctx, entry)
}

func (s *scanState) readAndChunkWithRetries(ctx context.Context, fd int, relPath []byte, initial *unix.Stat_t) ([]manifest.Extent, bool, unix.Stat_t, error) {
	cur := *initial
	for attempt := 0; attempt <= maxVolatileRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, false, cur, err
		}
		if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil {
			return nil, false, cur, fmt.Errorf("snapshot: seek start %q: %w", relPath, err)
		}

		extents, err := s.chunkFileByExtents(ctx, fd, cur.Size)
		if err != nil {
			if attempt < maxVolatileRetries {
				if fErr := unix.Fstat(fd, &cur); fErr != nil {
					return nil, false, cur, fmt.Errorf("snapshot: fstat retry %q: %w", relPath, fErr)
				}
				continue
			}
			return nil, false, cur, fmt.Errorf("snapshot: read %q: %w", relPath, err)
		}

		var post unix.Stat_t
		if err := unix.Fstat(fd, &post); err != nil {
			return nil, false, cur, fmt.Errorf("snapshot: post fstat %q: %w", relPath, err)
		}
		if statMatches(&cur, &post) && extentCoverSize(extents) == post.Size {
			return extents, false, post, nil
		}
		cur = post
		if attempt == maxVolatileRetries {
			// Best-effort volatile snapshot: ensure extents cover [0, actualEnd) consistently.
			return extents, true, post, nil
		}
	}
	return nil, true, cur, nil
}

func (s *scanState) chunkFileByExtents(ctx context.Context, fd int, fileSize int64) ([]manifest.Extent, error) {
	if fileSize == 0 {
		return nil, nil
	}
	ranges, err := detectSparseExtents(fd, fileSize)
	if err != nil {
		return nil, err
	}

	out := make([]manifest.Extent, 0, len(ranges))
	var expectedOffset int64
	for _, r := range ranges {
		if r.Offset != expectedOffset {
			return nil, fmt.Errorf("sparse range gap: got %d want %d", r.Offset, expectedOffset)
		}
		if r.Kind == manifest.ExtentHole {
			out = append(out, r)
			expectedOffset += r.Length
			continue
		}

		if _, err := unix.Seek(fd, r.Offset, io.SeekStart); err != nil {
			return nil, err
		}
		rd := &fdLimitedReader{
			ctx:     ctx,
			fd:      fd,
			rem:     r.Length,
			limiter: s.limiter,
		}
		var chunks []manifest.ChunkRef
		var readSum int64
		splitErr := s.req.Chunker.SplitWithBuffer(ctx, rd, s.scratch, func(ch []byte) error {
			readSum += int64(len(ch))
			s.stats.ChunkedBytes += uint64(len(ch)) //nolint:gosec // len(ch) >= 0

			var (
				chunkID string
				idErr   error
			)
			if s.req.IDKey.Purpose == keys.PurposeID {
				chunkID, idErr = crypto.ComputeChunkID(s.req.IDKey, ch)
				if idErr != nil {
					return idErr
				}
			} else {
				sum := sha256.Sum256(ch)
				chunkID = hex.EncodeToString(sum[:])
			}
			var codec chunker.CompressionCodec
			if !s.req.SkipSealing {
				compData, c, compErr := s.req.Compressor.Compress(ch)
				if compErr != nil {
					return compErr
				}
				sealed, sealErr := s.req.Sealer.Seal(s.req.OwnerID, chunkID, s.req.EncKey, compData)
				if sealErr != nil {
					return sealErr
				}
				if err := s.req.OnDataChunk(ctx, chunkID, sealed, c, len(ch)); err != nil {
					return err
				}
				codec = c
			}
			chunks = append(chunks, manifest.ChunkRef{
				ChunkID:      chunkID,
				PlaintextLen: uint32(len(ch)), //nolint:gosec // <= MaxAllowedChunkSize
				Codec:        codec,
			})
			return nil
		})
		if splitErr != nil {
			return nil, splitErr
		}
		if readSum == 0 {
			// File shrank to EOF before this extent; stop extending so Size matches read bytes.
			break
		}
		r.Length = readSum
		r.Chunks = chunks
		out = append(out, r)
		expectedOffset += readSum
		if readSum < rd.initial {
			// File truncated mid-read.
			break
		}
	}
	return out, nil
}

func detectSparseExtents(fd int, fileSize int64) ([]manifest.Extent, error) {
	if fileSize <= 0 {
		return nil, nil
	}
	firstData, err := unix.Seek(fd, 0, unix.SEEK_DATA)
	if err != nil {
		if errors.Is(err, unix.ENXIO) {
			return []manifest.Extent{{Kind: manifest.ExtentHole, Offset: 0, Length: fileSize}}, nil
		}
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
			return []manifest.Extent{{Kind: manifest.ExtentData, Offset: 0, Length: fileSize}}, nil
		}
		return nil, err
	}
	_ = firstData

	var extents []manifest.Extent
	var pos int64
	for pos < fileSize {
		dOff, err := unix.Seek(fd, pos, unix.SEEK_DATA)
		if err != nil {
			if errors.Is(err, unix.ENXIO) {
				extents = append(extents, manifest.Extent{
					Kind:   manifest.ExtentHole,
					Offset: pos,
					Length: fileSize - pos,
				})
				break
			}
			return nil, err
		}
		if dOff > fileSize {
			dOff = fileSize
		}
		if dOff > pos {
			extents = append(extents, manifest.Extent{
				Kind:   manifest.ExtentHole,
				Offset: pos,
				Length: dOff - pos,
			})
		}
		if dOff >= fileSize {
			break
		}

		hOff, err := unix.Seek(fd, dOff, unix.SEEK_HOLE)
		if err != nil {
			if errors.Is(err, unix.ENXIO) {
				hOff = fileSize
			} else {
				return nil, err
			}
		}
		if hOff > fileSize {
			hOff = fileSize
		}
		if hOff > dOff {
			extents = append(extents, manifest.Extent{
				Kind:   manifest.ExtentData,
				Offset: dOff,
				Length: hOff - dOff,
			})
		}
		pos = hOff
		if len(extents) > manifest.MaxExtentsPerFile {
			return nil, fmt.Errorf("%w: sparse extents exceed %d", ErrLimitExceeded, manifest.MaxExtentsPerFile)
		}
	}
	return extents, nil
}

func (s *scanState) buildEntryMeta(
	ctx context.Context,
	fd int,
	kind manifest.EntryKind,
	relPath []byte,
	st *unix.Stat_t,
	target []byte,
) (manifest.Entry, bool) {
	uid, gid, ok := unmapUIDGID(st.Uid, st.Gid, s.req.UIDBase, s.req.NamespaceSize)
	if !ok {
		nsSize := manifest.NormalizeUsernsSize(s.req.NamespaceSize)
		s.recordAnomaly(ctx, "uid_out_of_range", relPath, fmt.Sprintf("host uid:gid %d:%d outside uid_base=%d..%d", st.Uid, st.Gid, uint64(s.req.UIDBase), uint64(s.req.UIDBase)+uint64(nsSize)-1))
		return manifest.Entry{}, false
	}

	var xattrs []manifest.Xattr
	var opaque bool
	if fd >= 0 && (kind == manifest.KindFile || kind == manifest.KindDir) {
		rawX, xErr := readFDXattrs(fd)
		if xErr != nil {
			s.logger.Warn("snapshot: failed reading xattrs", slog.String("error", xErr.Error()))
		} else {
			var droppedCap bool
			xattrs, opaque, droppedCap = manifest.FilterScanXattrs(kind, rawX)
			if droppedCap {
				s.logger.Warn("snapshot: dropped security.capability xattr per ADR-0014",
					slog.String("sandbox_id", s.req.SandboxID),
					slog.String("path", string(relPath)),
				)
			}
		}
	}

	mode := manifest.SanitizeModeForIDs(st.Mode, uid, gid, s.req.NamespaceSize)
	if kind == manifest.KindSymlink {
		mode = 0o777
	}
	var size int64
	if kind == manifest.KindFile {
		size = st.Size
	}
	return manifest.Entry{
		Path:       relPath,
		Kind:       kind,
		Mode:       mode,
		UID:        uid,
		GID:        gid,
		Size:       size,
		MtimeNs:    timespecNs(st.Mtim),
		Opaque:     opaque,
		LinkTarget: target,
		Xattrs:     xattrs,
	}, true
}

func (s *scanState) recordAnomaly(ctx context.Context, kind string, relPath []byte, detail string) {
	s.stats.Anomalies++
	s.logger.Warn("snapshot anomaly skipped",
		slog.String("sandbox_id", s.req.SandboxID),
		slog.String("anomaly", kind),
		slog.String("path", string(relPath)),
		slog.String("detail", detail),
	)
	if s.req.OnAnomaly != nil {
		s.req.OnAnomaly(ctx, kind, relPath, detail)
	}
}

func unmapUIDGID(hostUID, hostGID, uidBase, namespaceSize uint32) (uint32, uint32, bool) {
	nsSize := uint64(manifest.NormalizeUsernsSize(namespaceSize))
	if uidBase == 0 {
		if uint64(hostUID) >= nsSize || uint64(hostGID) >= nsSize {
			return 0, 0, false
		}
		return hostUID, hostGID, true
	}
	if hostUID < uidBase || hostGID < uidBase {
		return 0, 0, false
	}
	u := uint64(hostUID) - uint64(uidBase)
	g := uint64(hostGID) - uint64(uidBase)
	if u >= nsSize || g >= nsSize || u > uint64(math.MaxUint32) || g > uint64(math.MaxUint32) {
		return 0, 0, false
	}
	return uint32(u), uint32(g), true
}

func readSortedDirNames(dirFD int) ([]string, error) {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("snapshot: dup dir fd: %w", err)
	}
	f := os.NewFile(uintptr(dupFD), "dir")
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Slice(names, func(i, j int) bool {
		return names[i] < names[j]
	})
	return names, nil
}

func readlinkatBytes(dirFD int, name string) ([]byte, error) {
	buf := make([]byte, 256)
	for {
		n, err := unix.Readlinkat(dirFD, name, buf)
		if err != nil {
			return nil, err
		}
		if n < len(buf) {
			return append([]byte(nil), buf[:n]...), nil
		}
		if len(buf) >= manifest.MaxPathBytes {
			return nil, fmt.Errorf("%w: symlink target exceeds %d bytes", ErrLimitExceeded, manifest.MaxPathBytes)
		}
		buf = make([]byte, min(len(buf)*2, manifest.MaxPathBytes+1))
	}
}

func readFDXattrs(fd int) (map[string][]byte, error) {
	sz, err := unix.Flistxattr(fd, nil)
	if err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EBADF) {
			return nil, nil
		}
		return nil, err
	}
	if sz <= 0 {
		return nil, nil
	}
	if sz > 64*1024 {
		sz = 64 * 1024
	}
	listBuf := make([]byte, sz)
	n, err := unix.Flistxattr(fd, listBuf)
	if err != nil {
		return nil, err
	}
	listBuf = listBuf[:n]
	out := make(map[string][]byte)
	for _, rawName := range bytes.Split(listBuf, []byte{0}) {
		if len(rawName) == 0 {
			continue
		}
		name := string(rawName)
		if !strings.HasPrefix(name, "user.") && name != "trusted.overlay.opaque" && name != "security.capability" {
			continue
		}
		vsz, err := unix.Fgetxattr(fd, name, nil)
		if err != nil || vsz < 0 || vsz > manifest.MaxXattrValueBytes {
			continue
		}
		val := make([]byte, vsz)
		if vsz > 0 {
			vn, gErr := unix.Fgetxattr(fd, name, val)
			if gErr != nil {
				continue
			}
			val = val[:vn]
		}
		out[name] = val
	}
	return out, nil
}

func joinRelBytes(prefix []byte, name string) []byte {
	if len(prefix) == 0 {
		return []byte(name)
	}
	out := make([]byte, len(prefix)+1+len(name))
	copy(out, prefix)
	out[len(prefix)] = '/'
	copy(out[len(prefix)+1:], name)
	return out
}

func timespecNs(ts unix.Timespec) int64 {
	return ts.Sec*1_000_000_000 + ts.Nsec
}

func statMatches(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev &&
		a.Ino == b.Ino &&
		a.Size == b.Size &&
		a.Mtim == b.Mtim &&
		a.Ctim == b.Ctim
}

// VerifyFileExtents re-chunks an open regular file descriptor and verifies that its sparse
// layout and chunk IDs match expected without mutating indexes or compressing blobs.
func VerifyFileExtents(
	ctx context.Context,
	f *os.File,
	fileSize int64,
	cfg chunker.Config,
	idKey keys.DerivedKey,
	expected []manifest.Extent,
) (bool, error) {
	if f == nil {
		return false, fmt.Errorf("%w: file is required", ErrInvalidConfig)
	}
	if fileSize == 0 {
		return len(expected) == 0, nil
	}
	rawFD := f.Fd()
	if rawFD > uintptr(math.MaxInt) {
		return false, fmt.Errorf("%w: file descriptor out of range", ErrInvalidConfig)
	}
	chk, err := chunker.New(cfg)
	if err != nil {
		return false, err
	}
	var stats ScanStats
	st := &scanState{
		req: &ScanRequest{
			SkipSealing: true,
			Chunker:     chk,
			IDKey:       idKey,
		},
		scratch: make([]byte, chk.Config().MaxSize),
		stats:   &stats,
	}
	got, err := st.chunkFileByExtents(ctx, int(rawFD), fileSize)
	if err != nil {
		return false, err
	}
	return extentsMatchContent(got, expected), nil
}

func extentsMatchContent(a, b []manifest.Extent) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind || a[i].Offset != b[i].Offset || a[i].Length != b[i].Length || len(a[i].Chunks) != len(b[i].Chunks) {
			return false
		}
		for j := range a[i].Chunks {
			if a[i].Chunks[j].ChunkID != b[i].Chunks[j].ChunkID || a[i].Chunks[j].PlaintextLen != b[i].Chunks[j].PlaintextLen {
				return false
			}
		}
	}
	return true
}

func extentCoverSize(extents []manifest.Extent) int64 {
	var total int64
	for _, e := range extents {
		total += e.Length
	}
	return total
}

func extentsEqual(a, b []manifest.Extent) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Kind != b[i].Kind || a[i].Offset != b[i].Offset || a[i].Length != b[i].Length || len(a[i].Chunks) != len(b[i].Chunks) {
			return false
		}
		for j := range a[i].Chunks {
			if a[i].Chunks[j] != b[i].Chunks[j] {
				return false
			}
		}
	}
	return true
}

type fdLimitedReader struct {
	ctx     context.Context
	fd      int
	rem     int64
	initial int64
	limiter *ioRateLimiter
}

func (r *fdLimitedReader) Read(p []byte) (int, error) {
	if r.initial == 0 && r.rem > 0 {
		r.initial = r.rem
	}
	if r.rem <= 0 {
		return 0, io.EOF
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > r.rem {
		p = p[:r.rem]
	}
	for {
		n, err := unix.Read(r.fd, p)
		if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
			if r.ctx.Err() != nil {
				return 0, r.ctx.Err()
			}
			time.Sleep(time.Millisecond)
			continue
		}
		if err != nil {
			return 0, err
		}
		if n == 0 {
			return 0, io.EOF
		}
		r.rem -= int64(n)
		if r.limiter != nil {
			if wErr := r.limiter.Wait(r.ctx, int64(n)); wErr != nil {
				return n, wErr
			}
		}
		return n, nil
	}
}

var _ = syscall.O_RDONLY
