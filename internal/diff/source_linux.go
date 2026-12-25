//go:build linux

package diff

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/snapshot"
)

type liveScanOptions struct {
	SandboxID     string
	OwnerID       string
	SandboxDir    string
	Kind          manifest.ScopeKind
	UIDBase       uint32
	NamespaceSize uint32
	ForceHash     bool
	Chunker       *chunker.Chunker
	IDKey         keys.DerivedKey
	Index         *snapshot.FileIndexStore
	Logger        *slog.Logger
}

type liveStats struct {
	IndexHits     uint64
	IndexMisses   uint64
	VolatileFiles uint64
}

type liveStreamSource struct {
	ch     chan manifest.Entry
	errCh  chan error
	cancel context.CancelFunc
	wg     sync.WaitGroup
	done   bool

	hits     atomic.Uint64
	misses   atomic.Uint64
	volatile atomic.Uint64
}

func newLiveSource(ctx context.Context, opts liveScanOptions) (EntrySource, func() liveStats, error) {
	if opts.Chunker == nil {
		return nil, nil, fmt.Errorf("%w: chunker is required for live diff", ErrInvalidRequest)
	}
	scanCtx, cancel := context.WithCancel(ctx)
	s := &liveStreamSource{
		ch:     make(chan manifest.Entry, 16),
		errCh:  make(chan error, 1),
		cancel: cancel,
	}

	req := &snapshot.ScanRequest{
		SandboxID:     opts.SandboxID,
		OwnerID:       opts.OwnerID,
		Kind:          opts.Kind,
		SandboxDir:    opts.SandboxDir,
		UIDBase:       opts.UIDBase,
		NamespaceSize: opts.NamespaceSize,
		Mode:          snapshot.ModeBestEffort,
		ForceRehash:   opts.ForceHash,
		SkipSealing:   true,
		Chunker:       opts.Chunker,
		IDKey:         opts.IDKey,
		Index:         opts.Index,
		Logger:        opts.Logger,
		OnEntry: func(c context.Context, ent manifest.Entry) error {
			select {
			case s.ch <- ent:
				return nil
			case <-c.Done():
				return c.Err()
			}
		},
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(s.ch)
		stats, err := snapshot.Scan(scanCtx, req)
		s.hits.Store(stats.IndexHits)
		s.misses.Store(stats.IndexMisses)
		s.volatile.Store(stats.VolatileFiles)
		s.errCh <- err
		close(s.errCh)
	}()

	statsFn := func() liveStats {
		return liveStats{
			IndexHits:     s.hits.Load(),
			IndexMisses:   s.misses.Load(),
			VolatileFiles: s.volatile.Load(),
		}
	}
	return s, statsFn, nil
}

func (s *liveStreamSource) Next(ctx context.Context) (manifest.Entry, bool, error) {
	if s.done {
		return manifest.Entry{}, false, nil
	}
	select {
	case <-ctx.Done():
		return manifest.Entry{}, false, ctx.Err()
	case ent, ok := <-s.ch:
		if ok {
			return ent, true, nil
		}
		s.done = true
		err, okErr := <-s.errCh
		if okErr && err != nil {
			return manifest.Entry{}, false, err
		}
		return manifest.Entry{}, false, nil
	}
}

func (s *liveStreamSource) Close() error {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
	return nil
}

type baseSourceOptions struct {
	LayerDirs     []string
	Excludes      []string
	NamespaceSize uint32
	Chunker       *chunker.Chunker
	IDKey         keys.DerivedKey
	Logger        *slog.Logger
}

type opaqueLayerPrefix struct {
	prefix    []byte
	fromLayer int
}

type overlayBaseSource struct {
	walkers      []*layerDirWalker
	cur          []manifest.Entry
	hasCur       []bool
	opaques      []opaqueLayerPrefix
	excludes     []string
	chunker      *chunker.Chunker
	idKey        keys.DerivedKey
	scratch      []byte
	lastPath     []byte
	lastLayerIdx int
}

func newOverlayBaseSource(
	_ context.Context,
	opts baseSourceOptions,
) (EntrySource, func(context.Context, *manifest.Entry, *manifest.Entry) (bool, error), error) {
	if opts.Chunker == nil {
		return nil, nil, fmt.Errorf("%w: chunker is required", ErrInvalidRequest)
	}
	walkers := make([]*layerDirWalker, 0, len(opts.LayerDirs))
	cleanup := func() {
		for _, w := range walkers {
			_ = w.close()
		}
	}
	for _, dir := range opts.LayerDirs {
		w, err := newLayerDirWalker(dir, opts.NamespaceSize, opts.Logger)
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		walkers = append(walkers, w)
	}

	s := &overlayBaseSource{
		walkers:      walkers,
		cur:          make([]manifest.Entry, len(walkers)),
		hasCur:       make([]bool, len(walkers)),
		excludes:     append([]string(nil), snapshot.DefaultSystemExcludes...),
		chunker:      opts.Chunker,
		idKey:        opts.IDKey,
		scratch:      make([]byte, opts.Chunker.Config().MaxSize),
		lastLayerIdx: -1,
	}
	s.excludes = append(s.excludes, opts.Excludes...)

	for i := range s.walkers {
		ent, ok, err := s.walkers[i].next()
		if err != nil {
			cleanup()
			return nil, nil, err
		}
		s.cur[i] = ent
		s.hasCur[i] = ok
	}

	return s, s.compareBaseFileContent, nil
}

func (s *overlayBaseSource) Close() error {
	var firstErr error
	for _, w := range s.walkers {
		if err := w.close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *overlayBaseSource) Next(ctx context.Context) (manifest.Entry, bool, error) {
	for {
		if err := ctx.Err(); err != nil {
			return manifest.Entry{}, false, err
		}

		var minPath []byte
		haveMin := false
		for i := range s.walkers {
			if !s.hasCur[i] {
				continue
			}
			if !haveMin || bytes.Compare(s.cur[i].Path, minPath) < 0 {
				minPath = s.cur[i].Path
				haveMin = true
			}
		}
		if !haveMin {
			return manifest.Entry{}, false, nil
		}

		s.pruneOpaques(minPath)

		winnerIdx := -1
		var winner manifest.Entry
		for i := range s.walkers {
			if !s.hasCur[i] || !bytes.Equal(s.cur[i].Path, minPath) {
				continue
			}
			ent := s.cur[i]
			nextEnt, ok, err := s.walkers[i].next()
			if err != nil {
				return manifest.Entry{}, false, err
			}
			s.cur[i] = nextEnt
			s.hasCur[i] = ok

			if s.suppressedByOpaque(minPath, i) {
				continue
			}
			if i > winnerIdx {
				winnerIdx = i
				winner = ent
			}
		}

		if winnerIdx < 0 {
			continue
		}
		if winner.Kind == manifest.KindWhiteout {
			// Lower-stack whiteouts delete entries from the merged base view without emitting whiteouts.
			continue
		}
		if winner.Kind == manifest.KindDir && winner.Opaque {
			pref := make([]byte, len(winner.Path)+1)
			copy(pref, winner.Path)
			pref[len(winner.Path)] = '/'
			s.opaques = append(s.opaques, opaqueLayerPrefix{prefix: pref, fromLayer: winnerIdx})
			// Clear normalized opaque flag on merged base view (base directory itself exists cleanly).
			winner.Opaque = false
		}
		if snapshot.MatchExclude(string(winner.Path), s.excludes) {
			continue
		}

		s.lastPath = append(s.lastPath[:0], winner.Path...)
		s.lastLayerIdx = winnerIdx
		return winner, true, nil
	}
}

func (s *overlayBaseSource) pruneOpaques(curKey []byte) {
	keep := s.opaques[:0]
	for _, op := range s.opaques {
		if bytes.Compare(curKey, op.prefix) > 0 && !bytes.HasPrefix(curKey, op.prefix) {
			continue
		}
		keep = append(keep, op)
	}
	s.opaques = keep
}

func (s *overlayBaseSource) suppressedByOpaque(p []byte, layerIdx int) bool {
	for _, op := range s.opaques {
		if layerIdx < op.fromLayer && bytes.HasPrefix(p, op.prefix) {
			return true
		}
	}
	return false
}

func (s *overlayBaseSource) compareBaseFileContent(ctx context.Context, leftBase, rightUpper *manifest.Entry) (bool, error) {
	if s.lastLayerIdx < 0 || !bytes.Equal(s.lastPath, leftBase.Path) {
		return false, fmt.Errorf("diff: internal layer cursor mismatch for %x", leftBase.Path)
	}
	rootFD := s.walkers[s.lastLayerIdx].rootFD
	relStr := string(leftBase.Path)
	fd, err := unix.Openat2(rootFD, relStr, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_NOCTTY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return false, fmt.Errorf("diff: open base file %q: %w", relStr, err)
	}
	defer func() { _ = unix.Close(fd) }()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false, fmt.Errorf("diff: fstat base file %q: %w", relStr, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return false, nil
	}
	if st.Size == 0 && rightUpper.Size == 0 {
		return true, nil
	}

	extents, err := s.chunkOpenFD(ctx, fd, st.Size)
	if err != nil {
		return false, err
	}
	return ExtentsEqual(extents, rightUpper.Extents), nil
}

func (s *overlayBaseSource) chunkOpenFD(ctx context.Context, fd int, fileSize int64) ([]manifest.Extent, error) {
	if fileSize <= 0 {
		return nil, nil
	}
	ranges, err := detectBaseSparseExtents(fd, fileSize)
	if err != nil {
		return nil, err
	}
	out := make([]manifest.Extent, 0, len(ranges))
	for _, r := range ranges {
		if r.Kind == manifest.ExtentHole {
			out = append(out, r)
			continue
		}
		if _, err := unix.Seek(fd, r.Offset, io.SeekStart); err != nil {
			return nil, err
		}
		rd := &limitFDReader{ctx: ctx, fd: fd, rem: r.Length}
		var chunks []manifest.ChunkRef
		if err := s.chunker.SplitWithBuffer(ctx, rd, s.scratch, func(ch []byte) error {
			var chunkID string
			if s.idKey.Purpose == keys.PurposeID {
				var idErr error
				chunkID, idErr = crypto.ComputeChunkID(s.idKey, ch)
				if idErr != nil {
					return idErr
				}
			} else {
				sum := sha256.Sum256(ch)
				chunkID = hex.EncodeToString(sum[:])
			}
			chunks = append(chunks, manifest.ChunkRef{
				ChunkID:      chunkID,
				PlaintextLen: uint32(len(ch)), //nolint:gosec // <= MaxAllowedChunkSize
			})
			return nil
		}); err != nil {
			return nil, err
		}
		r.Chunks = chunks
		out = append(out, r)
	}
	return out, nil
}

type limitFDReader struct {
	ctx context.Context
	fd  int
	rem int64
}

func (r *limitFDReader) Read(p []byte) (int, error) {
	if r.rem <= 0 {
		return 0, io.EOF
	}
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if int64(len(p)) > r.rem {
		p = p[:r.rem]
	}
	n, err := unix.Read(r.fd, p)
	if n > 0 {
		r.rem -= int64(n)
	}
	if n == 0 && err == nil {
		return 0, io.EOF
	}
	return n, err
}

func detectBaseSparseExtents(fd int, fileSize int64) ([]manifest.Extent, error) {
	if _, err := unix.Seek(fd, 0, unix.SEEK_DATA); err != nil {
		if errors.Is(err, unix.ENXIO) {
			return []manifest.Extent{{Kind: manifest.ExtentHole, Offset: 0, Length: fileSize}}, nil
		}
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) {
			return []manifest.Extent{{Kind: manifest.ExtentData, Offset: 0, Length: fileSize}}, nil
		}
		return nil, err
	}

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
	}
	return extents, nil
}

type pendingLayerDir struct {
	prefixWithSlash []byte
	relPath         []byte
	dirFD           int
	depth           int
}

type layerFrame struct {
	dirFD   int
	prefix  []byte
	names   []string
	idx     int
	pending []pendingLayerDir
	depth   int
}

type layerDirWalker struct {
	rootFD int
	nsSize uint32
	stack  []*layerFrame
	logger *slog.Logger
}

func newLayerDirWalker(dir string, nsSize uint32, logger *slog.Logger) (*layerDirWalker, error) {
	rootFD, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("diff: open layer dir %q: %w", dir, err)
	}
	names, err := readSortedLayerNames(rootFD)
	if err != nil {
		_ = unix.Close(rootFD)
		return nil, fmt.Errorf("diff: readdir layer %q: %w", dir, err)
	}
	return &layerDirWalker{
		rootFD: rootFD,
		nsSize: manifest.NormalizeUsernsSize(nsSize),
		stack: []*layerFrame{
			{
				dirFD: rootFD,
				names: names,
				depth: 0,
			},
		},
		logger: logger,
	}, nil
}

func (w *layerDirWalker) close() error {
	for i := len(w.stack) - 1; i >= 0; i-- {
		f := w.stack[i]
		for _, p := range f.pending {
			_ = unix.Close(p.dirFD)
		}
		if f.dirFD != w.rootFD && f.dirFD >= 0 {
			_ = unix.Close(f.dirFD)
		}
	}
	w.stack = nil
	if w.rootFD >= 0 {
		fd := w.rootFD
		w.rootFD = -1
		return unix.Close(fd)
	}
	return nil
}

func (w *layerDirWalker) next() (manifest.Entry, bool, error) {
	for len(w.stack) > 0 {
		f := w.stack[len(w.stack)-1]

		if f.idx >= len(f.names) {
			if len(f.pending) > 0 {
				sub := f.pending[0]
				f.pending = f.pending[1:]
				if err := w.pushDir(sub); err != nil {
					return manifest.Entry{}, false, err
				}
				continue
			}
			if f.dirFD != w.rootFD && f.dirFD >= 0 {
				_ = unix.Close(f.dirFD)
			}
			w.stack = w.stack[:len(w.stack)-1]
			continue
		}

		name := f.names[f.idx]
		if name == "." || name == ".." {
			f.idx++
			continue
		}
		relPath := joinRel(f.prefix, name)
		if len(f.pending) > 0 && bytes.Compare(f.pending[0].prefixWithSlash, relPath) < 0 {
			sub := f.pending[0]
			f.pending = f.pending[1:]
			if err := w.pushDir(sub); err != nil {
				return manifest.Entry{}, false, err
			}
			continue
		}
		f.idx++

		var st unix.Stat_t
		if err := unix.Fstatat(f.dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return manifest.Entry{}, false, fmt.Errorf("diff: fstatat base %q: %w", relPath, err)
		}

		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if f.depth+1 > manifest.MaxPathDepth {
				return manifest.Entry{}, false, fmt.Errorf("%w: base layer depth exceeds %d", ErrInvalidRequest, manifest.MaxPathDepth)
			}
			childFD, err := unix.Openat2(f.dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			if err != nil {
				if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
					continue
				}
				return manifest.Entry{}, false, fmt.Errorf("diff: openat2 base dir %q: %w", relPath, err)
			}
			var fst unix.Stat_t
			if fErr := unix.Fstat(childFD, &fst); fErr != nil || fst.Dev != st.Dev || fst.Ino != st.Ino {
				_ = unix.Close(childFD)
				continue
			}
			ent, ok := buildBaseEntry(childFD, manifest.KindDir, relPath, &fst, nil, w.nsSize)
			if !ok {
				_ = unix.Close(childFD)
				continue
			}
			withSlash := make([]byte, len(relPath)+1)
			copy(withSlash, relPath)
			withSlash[len(relPath)] = '/'
			f.pending = append(f.pending, pendingLayerDir{
				prefixWithSlash: withSlash,
				relPath:         relPath,
				dirFD:           childFD,
				depth:           f.depth + 1,
			})
			sort.Slice(f.pending, func(i, j int) bool {
				return bytes.Compare(f.pending[i].prefixWithSlash, f.pending[j].prefixWithSlash) < 0
			})
			return ent, true, nil

		case unix.S_IFLNK:
			target, err := readBaseLinkBytes(f.dirFD, name)
			if err != nil {
				if errors.Is(err, unix.ENOENT) {
					continue
				}
				return manifest.Entry{}, false, fmt.Errorf("diff: readlink base %q: %w", relPath, err)
			}
			ent, ok := buildBaseEntry(-1, manifest.KindSymlink, relPath, &st, target, w.nsSize)
			if !ok {
				continue
			}
			return ent, true, nil

		case unix.S_IFCHR:
			if unix.Major(st.Rdev) == 0 && unix.Minor(st.Rdev) == 0 {
				return manifest.Entry{
					Path:    relPath,
					Kind:    manifest.KindWhiteout,
					MtimeNs: baseTimespecNs(st.Mtim),
				}, true, nil
			}
			continue

		case unix.S_IFREG:
			fd, err := unix.Openat2(f.dirFD, name, &unix.OpenHow{
				Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_NOFOLLOW | unix.O_NOCTTY | unix.O_CLOEXEC,
				Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
			})
			var xfd = -1
			var fst unix.Stat_t
			if err == nil {
				if unix.Fstat(fd, &fst) == nil && (fst.Mode&unix.S_IFMT) == unix.S_IFREG {
					xfd = fd
				} else {
					_ = unix.Close(fd)
					continue
				}
			} else {
				fst = st
			}
			ent, ok := buildBaseEntry(xfd, manifest.KindFile, relPath, &fst, nil, w.nsSize)
			if xfd >= 0 {
				_ = unix.Close(xfd)
			}
			if !ok {
				continue
			}
			return ent, true, nil

		default:
			continue
		}
	}
	return manifest.Entry{}, false, nil
}

func (w *layerDirWalker) pushDir(sub pendingLayerDir) error {
	names, err := readSortedLayerNames(sub.dirFD)
	if err != nil {
		_ = unix.Close(sub.dirFD)
		return fmt.Errorf("diff: readdir base dir %q: %w", sub.relPath, err)
	}
	w.stack = append(w.stack, &layerFrame{
		dirFD:  sub.dirFD,
		prefix: sub.relPath,
		names:  names,
		depth:  sub.depth,
	})
	return nil
}

func buildBaseEntry(fd int, kind manifest.EntryKind, relPath []byte, st *unix.Stat_t, target []byte, nsSize uint32) (manifest.Entry, bool) {
	if manifest.ValidateNamespaceIDs(st.Uid, st.Gid, nsSize) != nil {
		return manifest.Entry{}, false
	}
	var xattrs []manifest.Xattr
	var opaque bool
	if fd >= 0 && (kind == manifest.KindFile || kind == manifest.KindDir) {
		if rawX, err := readBaseXattrs(fd); err == nil {
			xattrs, opaque, _ = manifest.FilterScanXattrs(kind, rawX)
		}
	}
	mode := manifest.SanitizeModeForIDs(st.Mode, st.Uid, st.Gid, nsSize)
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
		UID:        st.Uid,
		GID:        st.Gid,
		Size:       size,
		MtimeNs:    baseTimespecNs(st.Mtim),
		Opaque:     opaque,
		LinkTarget: target,
		Xattrs:     xattrs,
	}, true
}

func joinRel(prefix []byte, name string) []byte {
	if len(prefix) == 0 {
		return []byte(name)
	}
	out := make([]byte, len(prefix)+1+len(name))
	copy(out, prefix)
	out[len(prefix)] = '/'
	copy(out[len(prefix)+1:], name)
	return out
}

func readSortedLayerNames(dirFD int) ([]string, error) {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, err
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
	sort.Strings(names)
	return names, nil
}

func readBaseLinkBytes(dirFD int, name string) ([]byte, error) {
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
			return nil, fmt.Errorf("%w: base symlink target exceeds %d bytes", ErrInvalidRequest, manifest.MaxPathBytes)
		}
		buf = make([]byte, min(len(buf)*2, manifest.MaxPathBytes+1))
	}
}

func readBaseXattrs(fd int) (map[string][]byte, error) {
	sz, err := unix.Flistxattr(fd, nil)
	if err != nil || sz <= 0 {
		return nil, err
	}
	if sz > 1<<20 {
		sz = 1 << 20
	}
	namesBuf := make([]byte, sz)
	n, err := unix.Flistxattr(fd, namesBuf)
	if err != nil || n <= 0 {
		return nil, err
	}
	out := make(map[string][]byte)
	valBuf := make([]byte, manifest.MaxXattrValueBytes)
	for _, rawName := range strings.Split(string(namesBuf[:n]), "\x00") {
		if rawName == "" {
			continue
		}
		if !manifest.IsAllowlistedXattr(rawName) && rawName != "trusted.overlay.opaque" {
			continue
		}
		vn, vErr := unix.Fgetxattr(fd, rawName, valBuf)
		if vErr != nil || vn < 0 || vn > manifest.MaxXattrValueBytes {
			continue
		}
		cp := make([]byte, vn)
		copy(cp, valBuf[:vn])
		out[rawName] = cp
	}
	return out, nil
}

func baseTimespecNs(ts unix.Timespec) int64 {
	return ts.Sec*1_000_000_000 + ts.Nsec
}
