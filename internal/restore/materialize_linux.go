//go:build linux

package restore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
)

const (
	fsXFlagProjInherit uint32  = 0x00000200
	fsIocFSGetXattr    uintptr = 0x801c581f
	fsIocFSSetXattr    uintptr = 0x401c5820

	tempFilePrefix   = ".strata-rst-tmp-"
	overlayOpaqueKey = "trusted.overlay.opaque"
)

type fsXattr struct {
	Xflags     uint32
	Extsize    uint32
	Nextents   uint32
	Projid     uint32
	Cowextsize uint32
	Pad        [8]byte
}

type materializeRequest struct {
	sandboxDir       string
	sandboxID        string
	ownerID          string
	scope            manifest.ScopeKind
	stageName        string
	oldStageName     string
	targetName       string
	uidBase          uint32
	homeUID          uint32
	usernsSize       uint32
	maxBytes         int64
	parallelism      int
	root             manifest.Root
	sealer           *crypto.Sealer
	encKey           keys.DerivedKey
	idKey            keys.DerivedKey
	manKey           keys.DerivedKey
	resolveChunkKeys func(ctx context.Context, chunkKeyID string) (enc keys.DerivedKey, id keys.DerivedKey, err error)
	fetchChunk       func(ctx context.Context, chunkID string) ([]byte, error)
	beforeSwap       func()
	markSwapped      func() error
	faultHook        func(phase, sandboxID string) error
	logger           *slog.Logger
	resetWorkDir     bool
}

type materializeStats struct {
	entriesRestored uint64
	bytesRestored   int64
}

type pendingDirMeta struct {
	path    []byte
	mode    uint32
	hostUID int
	hostGID int
	mtimeNs int64
	opaque  bool
	xattrs  []manifest.Xattr
}

type pendingSymlink struct {
	path    []byte
	target  []byte
	hostUID int
	hostGID int
	mtimeNs int64
}

type chunkWriteJob struct {
	chunk  manifest.ChunkRef
	offset int64
}

// materializeAndSwap streams manifest entries into a same-filesystem projid=0 staging
// directory using openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS), verifies every chunk
// and the resulting staging tree, atomically swaps stage <-> target via RENAME_EXCHANGE
// (or RENAME_NOREPLACE on cold hydrate), and removes the swapped-out old tree before
// any project ID relabeling.
//
// Returns (stats, corruptDetected, err).
func materializeAndSwap(ctx context.Context, req materializeRequest) (materializeStats, bool, error) {
	if req.parallelism <= 0 {
		req.parallelism = 4
	}
	if req.logger == nil {
		req.logger = slog.Default()
	}

	sbFD, err := unix.Open(req.sandboxDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return materializeStats{}, false, fmt.Errorf("restore: open sandbox dir: %w", err)
	}
	defer func() { _ = unix.Close(sbFD) }()

	// Remove any leftover staging dir from an interrupted pre-swap run.
	_ = removeAtTree(sbFD, req.stageName)
	_ = removeAtTree(sbFD, req.oldStageName)

	if err := unix.Mkdirat(sbFD, req.stageName, 0o700); err != nil {
		return materializeStats{}, false, fmt.Errorf("restore: create staging dir: %w", err)
	}
	swapped := false
	defer func() {
		if !swapped {
			_ = removeAtTree(sbFD, req.stageName)
		}
	}()

	stageFD, err := openat2Dir(sbFD, req.stageName)
	if err != nil {
		return materializeStats{}, false, fmt.Errorf("restore: open staging dir: %w", err)
	}
	clearProjID(stageFD)

	var (
		stats          materializeStats
		allocatedBytes int64
		prevPath       []byte
		hasPrev        bool
		tmpSeq         atomic.Uint64
		nonDirStack    [][]byte
		createdDirs    = make(map[uint64]struct{})
		implicitDirs   uint64
		dirs           []pendingDirMeta
		symlinks       []pendingSymlink
		corruptHit     atomic.Bool
	)

	markCorrupt := func(cause error) error {
		corruptHit.Store(true)
		req.logger.Error("restore integrity check failed",
			slog.String("sandbox_id", req.sandboxID),
			slog.String("scope", string(req.scope)),
			slog.String("detail", cause.Error()),
		)
		return fmt.Errorf("%w", ErrCorrupt)
	}

	readErr := manifest.ReadEntriesInNamespace(ctx, req.root, req.sealer, req.manKey, req.usernsSize, req.fetchChunk, func(e manifest.Entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := manifest.ValidateEntryWithNamespace(&e, req.usernsSize); err != nil {
			return markCorrupt(err)
		}
		if hasPrev && bytes.Compare(prevPath, e.Path) >= 0 {
			return markCorrupt(fmt.Errorf("duplicate or out-of-order entry path"))
		}
		prevPath = append(prevPath[:0], e.Path...)
		hasPrev = true

		if e.Kind == manifest.KindWhiteout && req.scope != manifest.ScopeSystem {
			return markCorrupt(fmt.Errorf("whiteout disallowed outside system scope"))
		}

		// Reject any entry nested beneath an already-declared non-directory (e.g. symlink/file/whiteout).
		var badNonDir bool
		nonDirStack, badNonDir = pruneAndCheckNonDir(e.Path, nonDirStack)
		if badNonDir {
			return markCorrupt(fmt.Errorf("entry traverses non-directory ancestor"))
		}

		hostUID, hostGID, uErr := mapHostUIDs(req.uidBase, e.UID, e.GID, req.usernsSize)
		if uErr != nil {
			return markCorrupt(uErr)
		}
		safeMode := manifest.SanitizeModeForIDs(e.Mode, e.UID, e.GID, req.usernsSize)

		switch e.Kind {
		case manifest.KindDir:
			if len(e.Xattrs) > 0 {
				for _, xa := range e.Xattrs {
					if !manifest.IsAllowlistedXattr(xa.Name) || xa.Name == overlayOpaqueKey {
						return markCorrupt(fmt.Errorf("disallowed xattr in manifest"))
					}
				}
			}
			parentFD, baseName, closeFn, pErr := ensureEntryParent(stageFD, e.Path, req.uidBase, createdDirs, &implicitDirs)
			if pErr != nil {
				return markCorrupt(pErr)
			}
			mkErr := unix.Mkdirat(parentFD, baseName, 0o755)
			closeFn()
			if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				return fmt.Errorf("restore: mkdir %q: %w", string(e.Path), mkErr)
			}
			dHash := pathDigest64(e.Path)
			if _, wasImplicit := createdDirs[dHash]; wasImplicit {
				delete(createdDirs, dHash)
				if implicitDirs > 0 {
					implicitDirs--
				}
			}
			dirs = append(dirs, pendingDirMeta{
				path:    append([]byte(nil), e.Path...),
				mode:    safeMode,
				hostUID: hostUID,
				hostGID: hostGID,
				mtimeNs: e.MtimeNs,
				opaque:  e.Opaque,
				xattrs:  e.Xattrs,
			})

		case manifest.KindFile:
			if e.Size < 0 {
				return markCorrupt(fmt.Errorf("negative file size"))
			}
			jobsList, vErr := buildExtentChunkJobs(e)
			if vErr != nil {
				return markCorrupt(vErr)
			}
			var fileAlloc int64
			for _, j := range jobsList {
				fileAlloc += int64(j.chunk.PlaintextLen)
			}
			if req.maxBytes > 0 && allocatedBytes+fileAlloc > req.maxBytes {
				return fmt.Errorf("%w: checkpoint allocated %d bytes exceeds disk limit %d bytes", ErrQuotaExceeded, allocatedBytes+fileAlloc, req.maxBytes)
			}
			parentFD, baseName, closeFn, pErr := ensureEntryParent(stageFD, e.Path, req.uidBase, createdDirs, &implicitDirs)
			if pErr != nil {
				return markCorrupt(pErr)
			}
			if mErr := materializeRegularFile(
				ctx, parentFD, baseName, tmpSeq.Add(1), e, hostUID, hostGID, jobsList, req, markCorrupt,
			); mErr != nil {
				closeFn()
				return mErr
			}
			closeFn()
			nonDirStack = pushNonDirPrefix(nonDirStack, e.Path)
			allocatedBytes += fileAlloc
			stats.bytesRestored += e.Size

		case manifest.KindHardlink:
			srcParentFD, srcBase, srcClose, sErr := openExistingParent(stageFD, e.LinkTarget)
			if sErr != nil {
				return markCorrupt(fmt.Errorf("hardlink references nonexistent target: %w", sErr))
			}
			var tgtSt unix.Stat_t
			if fErr := unix.Fstatat(srcParentFD, srcBase, &tgtSt, unix.AT_SYMLINK_NOFOLLOW); fErr != nil || (tgtSt.Mode&unix.S_IFMT) != unix.S_IFREG {
				srcClose()
				return markCorrupt(fmt.Errorf("hardlink target is not an existing regular file"))
			}
			dstParentFD, dstBase, dstClose, dErr := ensureEntryParent(stageFD, e.Path, req.uidBase, createdDirs, &implicitDirs)
			if dErr != nil {
				srcClose()
				return markCorrupt(dErr)
			}
			lErr := unix.Linkat(srcParentFD, srcBase, dstParentFD, dstBase, 0)
			dstClose()
			srcClose()
			if lErr != nil {
				return fmt.Errorf("restore: linkat: %w", lErr)
			}
			nonDirStack = pushNonDirPrefix(nonDirStack, e.Path)

		case manifest.KindWhiteout:
			parentFD, baseName, closeFn, pErr := ensureEntryParent(stageFD, e.Path, req.uidBase, createdDirs, &implicitDirs)
			if pErr != nil {
				return markCorrupt(pErr)
			}
			// Host 0:0 whiteout char(0,0), strictly non-executable mode 0644 (AGENTS risk #1, ADR-0015).
			mErr := unix.Mknodat(parentFD, baseName, unix.S_IFCHR|0o644, 0)
			if mErr == nil && os.Geteuid() == 0 {
				mErr = unix.Fchownat(parentFD, baseName, 0, 0, unix.AT_SYMLINK_NOFOLLOW)
			}
			if mErr == nil {
				mErr = setMtimeNoFollow(parentFD, baseName, e.MtimeNs)
			}
			closeFn()
			if mErr != nil {
				return fmt.Errorf("restore: whiteout %q: %w", string(e.Path), mErr)
			}
			nonDirStack = pushNonDirPrefix(nonDirStack, e.Path)

		case manifest.KindSymlink:
			symlinks = append(symlinks, pendingSymlink{
				path:    append([]byte(nil), e.Path...),
				target:  append([]byte(nil), e.LinkTarget...),
				hostUID: hostUID,
				hostGID: hostGID,
				mtimeNs: e.MtimeNs,
			})
			nonDirStack = pushNonDirPrefix(nonDirStack, e.Path)

		default:
			return markCorrupt(fmt.Errorf("unknown manifest entry kind %d", e.Kind))
		}

		stats.entriesRestored++
		return nil
	})
	if readErr != nil {
		_ = unix.Close(stageFD)
		if errors.Is(readErr, manifest.ErrCorruptManifest) || errors.Is(readErr, manifest.ErrInvalidManifest) || errors.Is(readErr, crypto.ErrAuthFailed) {
			return materializeStats{}, true, markCorrupt(readErr)
		}
		return materializeStats{}, corruptHit.Load(), readErr
	}

	if stats.entriesRestored != req.root.EntryCount {
		_ = unix.Close(stageFD)
		return materializeStats{}, true, markCorrupt(fmt.Errorf("entry count %d != root %d", stats.entriesRestored, req.root.EntryCount))
	}

	// Create symlinks LAST so no materialization operation ever runs after symlink creation.
	for _, sl := range symlinks {
		parentFD, baseName, closeFn, pErr := ensureEntryParent(stageFD, sl.path, req.uidBase, createdDirs, &implicitDirs)
		if pErr != nil {
			_ = unix.Close(stageFD)
			return materializeStats{}, true, markCorrupt(pErr)
		}
		err := unix.Symlinkat(string(sl.target), parentFD, baseName)
		if err == nil && os.Geteuid() == 0 && sl.hostUID >= 0 && sl.hostGID >= 0 {
			err = unix.Fchownat(parentFD, baseName, sl.hostUID, sl.hostGID, unix.AT_SYMLINK_NOFOLLOW)
		}
		if err == nil {
			err = setMtimeNoFollow(parentFD, baseName, sl.mtimeNs)
		}
		closeFn()
		if err != nil {
			_ = unix.Close(stageFD)
			return materializeStats{}, false, fmt.Errorf("restore: symlink %q: %w", string(sl.path), err)
		}
	}

	// Finalize directories deepest-first (xattrs, opaque flag, ownership, mode, mtime_ns).
	for i := len(dirs) - 1; i >= 0; i-- {
		d := dirs[i]
		parentFD, baseName, closeFn, pErr := openExistingParent(stageFD, d.path)
		if pErr != nil {
			_ = unix.Close(stageFD)
			return materializeStats{}, false, pErr
		}
		dirFD, oErr := openat2Dir(parentFD, baseName)
		if oErr != nil {
			closeFn()
			_ = unix.Close(stageFD)
			return materializeStats{}, false, oErr
		}
		applyErr := applyDirMetadata(parentFD, baseName, dirFD, d)
		_ = unix.Close(dirFD)
		closeFn()
		if applyErr != nil {
			_ = unix.Close(stageFD)
			return materializeStats{}, false, applyErr
		}
	}

	// Root permissions on stageFD must match sandbox top-level upper/ or home/.
	applyTopLevelStageAttrs(stageFD, req)

	// Verify the materialized staging filesystem tree matches expected count, safety, and invariants.
	diskCount, err := verifyStageRooted(stageFD, req.scope, req.uidBase, req.usernsSize)
	if err != nil {
		_ = unix.Close(stageFD)
		return materializeStats{}, true, markCorrupt(err)
	}
	if diskCount != req.root.EntryCount+implicitDirs {
		_ = unix.Close(stageFD)
		return materializeStats{}, true, markCorrupt(fmt.Errorf("staged disk count %d != root %d+%d", diskCount, req.root.EntryCount, implicitDirs))
	}

	if err := unix.Syncfs(stageFD); err != nil {
		_ = unix.Close(stageFD)
		return materializeStats{}, false, fmt.Errorf("restore: sync staging: %w", err)
	}
	_ = unix.Close(stageFD)

	if req.beforeSwap != nil {
		req.beforeSwap()
	}

	if req.faultHook != nil {
		if err := req.faultHook(PhaseSwap, req.sandboxID); err != nil {
			return materializeStats{}, false, err
		}
	}

	// Atomic swap: stage <-> target via RENAME_EXCHANGE, or RENAME_NOREPLACE if target absent (cold hydrate).
	var targetSt unix.Stat_t
	targetExists := unix.Fstatat(sbFD, req.targetName, &targetSt, unix.AT_SYMLINK_NOFOLLOW) == nil
	if targetExists {
		if err := unix.Renameat2(sbFD, req.stageName, sbFD, req.targetName, unix.RENAME_EXCHANGE); err != nil {
			return materializeStats{}, false, fmt.Errorf("restore: atomic rename exchange: %w", err)
		}
		swapped = true
		if err := unix.Renameat2(sbFD, req.stageName, sbFD, req.oldStageName, unix.RENAME_NOREPLACE); err != nil {
			// Best-effort alias for cleanup; old tree also lives at req.stageName if alias failed.
			_ = removeAtTree(sbFD, req.stageName)
		}
	} else {
		if err := unix.Renameat2(sbFD, req.stageName, sbFD, req.targetName, unix.RENAME_NOREPLACE); err != nil {
			return materializeStats{}, false, fmt.Errorf("restore: atomic rename target: %w", err)
		}
		swapped = true
	}

	if req.markSwapped != nil {
		if err := req.markSwapped(); err != nil {
			req.logger.Warn("failed to record swap phase in SQLite", slog.String("error", err.Error()))
		}
	}
	if req.faultHook != nil {
		if err := req.faultHook(PhaseCleanup, req.sandboxID); err != nil {
			return stats, false, err
		}
	}

	// Remove the old tree FIRST so proj_id quota usage drops to 0 before relabeling restored tree.
	if err := removeAtTree(sbFD, req.oldStageName); err != nil {
		return stats, false, fmt.Errorf("restore: cleanup old tree: %w", err)
	}
	_ = removeAtTree(sbFD, req.stageName)

	// Recreate empty overlay work/ directory on system restore so OverlayFS stays clean.
	if req.resetWorkDir {
		_ = removeAtTree(sbFD, "work")
		if mkErr := unix.Mkdirat(sbFD, "work", 0o755); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
			return stats, false, fmt.Errorf("restore: recreate overlay work dir: %w", mkErr)
		}
		if workFD, oErr := openat2Dir(sbFD, "work"); oErr == nil {
			if os.Geteuid() == 0 && req.uidBase > 0 {
				_ = unix.Fchown(workFD, int(req.uidBase), int(req.uidBase))
			}
			_ = unix.Fchmod(workFD, 0o755)
			_ = unix.Close(workFD)
		}
	}

	return stats, false, nil
}

func cleanupSubdirRooted(sandboxDir, subName string) error {
	sbFD, err := unix.Open(sandboxDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(sbFD) }()
	return removeAtTree(sbFD, subName)
}

func buildExtentChunkJobs(e manifest.Entry) ([]chunkWriteJob, error) {
	if e.Size == 0 {
		if len(e.Extents) > 0 {
			return nil, fmt.Errorf("empty file carries extents")
		}
		return nil, nil
	}
	if len(e.Extents) == 0 {
		return nil, fmt.Errorf("non-empty file missing extents")
	}

	var expectedOff int64
	var jobsList []chunkWriteJob
	for _, ext := range e.Extents {
		if ext.Offset != expectedOff || ext.Length <= 0 || expectedOff+ext.Length > e.Size {
			return nil, fmt.Errorf("invalid or overlapping extent")
		}
		switch ext.Kind {
		case manifest.ExtentHole:
			if len(ext.Chunks) != 0 {
				return nil, fmt.Errorf("hole extent carries chunks")
			}
			expectedOff += ext.Length
		case manifest.ExtentData:
			var chunkOff = ext.Offset
			var sum int64
			for _, ch := range ext.Chunks {
				if ch.PlaintextLen == 0 {
					return nil, fmt.Errorf("zero-length chunk in extent")
				}
				jobsList = append(jobsList, chunkWriteJob{chunk: ch, offset: chunkOff})
				chunkOff += int64(ch.PlaintextLen)
				sum += int64(ch.PlaintextLen)
			}
			if sum != ext.Length {
				return nil, fmt.Errorf("chunk sum %d != extent len %d", sum, ext.Length)
			}
			expectedOff += ext.Length
		default:
			return nil, fmt.Errorf("unknown extent kind %d", ext.Kind)
		}
	}
	if expectedOff != e.Size {
		return nil, fmt.Errorf("extents cover %d != size %d", expectedOff, e.Size)
	}
	return jobsList, nil
}

func materializeRegularFile(
	ctx context.Context,
	parentFD int,
	baseName string,
	seq uint64,
	e manifest.Entry,
	hostUID, hostGID int,
	jobsList []chunkWriteJob,
	req materializeRequest,
	markCorrupt func(error) error,
) error {
	tmpName := tempFilePrefix + strconv.FormatUint(seq, 10)
	tmpFD, err := unix.Openat2(parentFD, tmpName, &unix.OpenHow{
		Flags:   unix.O_RDWR | unix.O_CREAT | unix.O_EXCL | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Mode:    0o600,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		return fmt.Errorf("restore: create temp file %q: %w", string(e.Path), err)
	}
	committed := false
	defer func() {
		if tmpFD >= 0 {
			_ = unix.Close(tmpFD)
		}
		if !committed {
			_ = unix.Unlinkat(parentFD, tmpName, 0)
		}
	}()

	if e.Size > 0 {
		if err := unix.Ftruncate(tmpFD, e.Size); err != nil {
			return fmt.Errorf("restore: truncate %q to %d: %w", string(e.Path), e.Size, err)
		}
	}

	if len(jobsList) > 0 {
		if err := fetchVerifyWriteChunks(ctx, tmpFD, jobsList, req, markCorrupt); err != nil {
			return err
		}
	}

	if err := applyUserXattrsFD(tmpFD, e.Xattrs); err != nil {
		return fmt.Errorf("restore: xattr %q: %w", string(e.Path), err)
	}
	if os.Geteuid() == 0 && hostUID >= 0 && hostGID >= 0 {
		if err := unix.Fchown(tmpFD, hostUID, hostGID); err != nil {
			return fmt.Errorf("restore: chown %q: %w", string(e.Path), err)
		}
	}
	if err := unix.Fchmod(tmpFD, manifest.SanitizeModeForIDs(e.Mode, e.UID, e.GID, req.usernsSize)); err != nil {
		return fmt.Errorf("restore: chmod %q: %w", string(e.Path), err)
	}
	if err := unix.Close(tmpFD); err != nil {
		tmpFD = -1
		return fmt.Errorf("restore: close %q: %w", string(e.Path), err)
	}
	tmpFD = -1

	if err := setMtimeNoFollow(parentFD, tmpName, e.MtimeNs); err != nil {
		return fmt.Errorf("restore: utimens %q: %w", string(e.Path), err)
	}
	if err := unix.Renameat2(parentFD, tmpName, parentFD, baseName, unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("restore: rename %q: %w", string(e.Path), err)
	}
	committed = true
	return nil
}

func fetchVerifyWriteChunks(
	ctx context.Context,
	tmpFD int,
	jobsList []chunkWriteJob,
	req materializeRequest,
	markCorrupt func(error) error,
) error {
	processOne := func(wCtx context.Context, job chunkWriteJob) error {
		sealed, err := req.fetchChunk(wCtx, job.chunk.ChunkID)
		if err != nil {
			return err
		}
		encKey := req.encKey
		idKey := req.idKey
		if req.resolveChunkKeys != nil {
			chunkKeyID, kErr := crypto.ExtractKeyID(sealed)
			if kErr != nil {
				return markCorrupt(kErr)
			}
			if chunkKeyID != encKey.KeyID {
				encKey, idKey, kErr = req.resolveChunkKeys(wCtx, chunkKeyID)
				if kErr != nil {
					return markCorrupt(kErr)
				}
			}
		}
		compData, err := req.sealer.Open(req.ownerID, job.chunk.ChunkID, encKey, sealed)
		if err != nil {
			return markCorrupt(err)
		}
		compData = append([]byte(nil), compData...) // keep lint clean; plain computed below
		plain, err := chunker.Decompress(job.chunk.Codec, compData, int(job.chunk.PlaintextLen))
		if err != nil {
			return markCorrupt(err)
		}
		if len(plain) != int(job.chunk.PlaintextLen) {
			return markCorrupt(fmt.Errorf("decompressed len %d != %d", len(plain), job.chunk.PlaintextLen))
		}
		actualID, err := crypto.ComputeChunkID(idKey, plain)
		if err != nil {
			return markCorrupt(err)
		}
		if subtle.ConstantTimeCompare([]byte(actualID), []byte(job.chunk.ChunkID)) != 1 {
			return markCorrupt(fmt.Errorf("chunk HMAC mismatch"))
		}
		return pwriteAll(tmpFD, plain, job.offset)
	}

	if len(jobsList) == 1 || req.parallelism <= 1 {
		for _, job := range jobsList {
			if err := processOne(ctx, job); err != nil {
				return err
			}
		}
		return nil
	}

	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	ch := make(chan chunkWriteJob, len(jobsList))
	for _, j := range jobsList {
		ch <- j
	}
	close(ch)

	var firstErr error
	var errOnce sync.Once
	var wg sync.WaitGroup
	workers := min(req.parallelism, len(jobsList))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				if workCtx.Err() != nil {
					return
				}
				if err := processOne(workCtx, j); err != nil {
					errOnce.Do(func() {
						firstErr = err
						cancel()
					})
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

func pwriteAll(fd int, data []byte, offset int64) error {
	for len(data) > 0 {
		n, err := unix.Pwrite(fd, data, offset)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("restore: pwrite: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("restore: short pwrite at %d", offset)
		}
		data = data[n:]
		offset += int64(n)
	}
	return nil
}

func ensureEntryParent(stageFD int, relPath []byte, uidBase uint32, createdDirs map[uint64]struct{}, implicitDirs *uint64) (parentFD int, baseName string, closeFn func(), err error) {
	parts := bytes.Split(relPath, []byte{'/'})
	cur := stageFD
	var opened []int
	closeAll := func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = unix.Close(opened[i])
		}
	}

	var prefixLen int
	for i := 0; i < len(parts)-1; i++ {
		if i > 0 {
			prefixLen++
		}
		prefixLen += len(parts[i])
		seg := string(parts[i])
		nextFD, oErr := openat2Dir(cur, seg)
		if oErr != nil {
			if !errors.Is(oErr, unix.ENOENT) {
				closeAll()
				return -1, "", nil, oErr
			}
			if mkErr := unix.Mkdirat(cur, seg, 0o755); mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
				closeAll()
				return -1, "", nil, mkErr
			}
			nextFD, oErr = openat2Dir(cur, seg)
			if oErr != nil {
				closeAll()
				return -1, "", nil, oErr
			}
			if os.Geteuid() == 0 && uidBase > 0 {
				_ = unix.Fchown(nextFD, int(uidBase), int(uidBase))
			}
			pHash := pathDigest64(relPath[:prefixLen])
			if _, seen := createdDirs[pHash]; !seen {
				createdDirs[pHash] = struct{}{}
				*implicitDirs++
			}
		}
		opened = append(opened, nextFD)
		cur = nextFD
	}

	return cur, string(parts[len(parts)-1]), closeAll, nil
}

func openExistingParent(stageFD int, relPath []byte) (parentFD int, baseName string, closeFn func(), err error) {
	parts := bytes.Split(relPath, []byte{'/'})
	cur := stageFD
	var opened []int
	closeAll := func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = unix.Close(opened[i])
		}
	}

	for i := 0; i < len(parts)-1; i++ {
		nextFD, oErr := openat2Dir(cur, string(parts[i]))
		if oErr != nil {
			closeAll()
			return -1, "", nil, oErr
		}
		opened = append(opened, nextFD)
		cur = nextFD
	}
	return cur, string(parts[len(parts)-1]), closeAll, nil
}

func openat2Dir(parentFD int, name string) (int, error) {
	return unix.Openat2(parentFD, name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
	})
}

func applyUserXattrsFD(fd int, xattrs []manifest.Xattr) error {
	for _, xa := range xattrs {
		if !manifest.IsAllowlistedXattr(xa.Name) {
			return fmt.Errorf("disallowed xattr %q", xa.Name)
		}
		if err := unix.Fsetxattr(fd, xa.Name, xa.Value, 0); err != nil {
			if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
				continue
			}
			return err
		}
	}
	return nil
}

func applyDirMetadata(parentFD int, baseName string, dirFD int, d pendingDirMeta) error {
	if err := applyUserXattrsFD(dirFD, d.xattrs); err != nil {
		return fmt.Errorf("restore: dir xattr %q: %w", string(d.path), err)
	}
	if d.opaque {
		if err := unix.Fsetxattr(dirFD, overlayOpaqueKey, []byte("y"), 0); err != nil {
			if !errors.Is(err, unix.ENOTSUP) && !errors.Is(err, unix.EOPNOTSUPP) {
				return fmt.Errorf("restore: set overlay opaque on %q: %w", string(d.path), err)
			}
		}
	}
	if os.Geteuid() == 0 && d.hostUID >= 0 && d.hostGID >= 0 {
		if err := unix.Fchown(dirFD, d.hostUID, d.hostGID); err != nil {
			return fmt.Errorf("restore: chown dir %q: %w", string(d.path), err)
		}
	}
	if err := unix.Fchmod(dirFD, d.mode&0o7777); err != nil {
		return fmt.Errorf("restore: chmod dir %q: %w", string(d.path), err)
	}
	if err := setMtimeNoFollow(parentFD, baseName, d.mtimeNs); err != nil {
		return fmt.Errorf("restore: utimens dir %q: %w", string(d.path), err)
	}
	return nil
}

func applyTopLevelStageAttrs(stageFD int, req materializeRequest) {
	mode := uint32(0o755)
	owner, _, err := mapHostUIDs(req.uidBase, 0, 0, req.usernsSize)
	if req.scope == manifest.ScopeHome {
		mode = 0o750
		owner, _, err = mapHostUIDs(req.uidBase, req.homeUID, req.homeUID, req.usernsSize)
	}
	if err == nil && os.Geteuid() == 0 && req.uidBase > 0 {
		_ = unix.Fchown(stageFD, owner, owner)
	}
	_ = unix.Fchmod(stageFD, mode)
}

func setMtimeNoFollow(parentFD int, name string, mtimeNs int64) error {
	if mtimeNs < 0 {
		mtimeNs = 0
	}
	ts := [2]unix.Timespec{
		{Sec: 0, Nsec: unix.UTIME_OMIT},
		unix.NsecToTimespec(mtimeNs),
	}
	return unix.UtimesNanoAt(parentFD, name, ts[:], unix.AT_SYMLINK_NOFOLLOW)
}

func verifyStageRooted(stageFD int, scope manifest.ScopeKind, uidBase, usernsSize uint32) (uint64, error) {
	nsSize := uint64(manifest.NormalizeUsernsSize(usernsSize))
	inRange := func(uid, gid uint32) bool {
		return uint64(uid) >= uint64(uidBase) &&
			uint64(gid) >= uint64(uidBase) &&
			uint64(uid) < uint64(uidBase)+nsSize &&
			uint64(gid) < uint64(uidBase)+nsSize
	}
	var count uint64
	var walk func(dirFD int) error
	walk = func(dirFD int) error {
		dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(dupFD), "stage-verify")
		if _, err := f.Seek(0, 0); err != nil {
			_ = f.Close()
			return err
		}
		names, rErr := f.Readdirnames(-1)
		_ = f.Close()
		if rErr != nil {
			return rErr
		}
		sort.Strings(names)
		for _, name := range names {
			if strings.HasPrefix(name, tempFilePrefix) {
				return fmt.Errorf("leftover staging temp file %q", name)
			}
			var st unix.Stat_t
			if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return err
			}
			count++
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				if uidBase > 0 && os.Geteuid() == 0 {
					if !inRange(st.Uid, st.Gid) {
						return fmt.Errorf("dir owner outside sandbox uid range")
					}
				}
				childFD, oErr := openat2Dir(dirFD, name)
				if oErr != nil {
					return oErr
				}
				wErr := walk(childFD)
				_ = unix.Close(childFD)
				if wErr != nil {
					return wErr
				}
			case unix.S_IFREG, unix.S_IFLNK:
				if uidBase > 0 && os.Geteuid() == 0 {
					if !inRange(st.Uid, st.Gid) {
						return fmt.Errorf("entry owner outside sandbox uid range")
					}
				}
			case unix.S_IFCHR:
				if scope != manifest.ScopeSystem || unix.Major(st.Rdev) != 0 || unix.Minor(st.Rdev) != 0 {
					return fmt.Errorf("forbidden device node in staging")
				}
				if os.Geteuid() == 0 && (st.Uid != 0 || st.Gid != 0) {
					return fmt.Errorf("whiteout not owned by host 0:0")
				}
				if st.Mode&0o7111 != 0 {
					return fmt.Errorf("whiteout carries execute or setid bits")
				}
			default:
				return fmt.Errorf("forbidden special file type in staging")
			}
		}
		return nil
	}
	if err := walk(stageFD); err != nil {
		return 0, err
	}
	return count, nil
}

func clearProjID(fd int) {
	var fx fsXattr
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFSGetXattr, uintptr(unsafe.Pointer(&fx))) // #nosec G103
	if errno != 0 {
		return
	}
	fx.Projid = 0
	fx.Xflags &^= fsXFlagProjInherit
	_, _, _ = unix.Syscall(unix.SYS_IOCTL, uintptr(fd), fsIocFSSetXattr, uintptr(unsafe.Pointer(&fx))) // #nosec G103
}

func removeAtTree(parentFD int, name string) error {
	var st unix.Stat_t
	err := unix.Fstatat(parentFD, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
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
	if os.Geteuid() == 0 && st.Mode&0o700 != 0o700 {
		_ = unix.Fchmod(dirFD, 0o700)
	}
	wErr := removeChildrenFD(dirFD)
	_ = unix.Close(dirFD)
	if wErr != nil {
		return wErr
	}
	return unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR)
}

func removeChildrenFD(dirFD int) error {
	dupFD, err := unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(dupFD), "rm-dir")
	if _, err := f.Seek(0, 0); err != nil {
		_ = f.Close()
		return err
	}
	names, err := f.Readdirnames(-1)
	_ = f.Close()
	if err != nil {
		return err
	}
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			if err := removeAtTree(dirFD, name); err != nil {
				return err
			}
		} else {
			if err := unix.Unlinkat(dirFD, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				return err
			}
		}
	}
	return nil
}

func mapHostUIDs(uidBase, uid, gid, usernsSize uint32) (int, int, error) {
	return manifest.MapHostIDs(uidBase, uid, gid, usernsSize)
}

func pathDigest64(p []byte) uint64 {
	sum := sha256.Sum256(p)
	return binary.BigEndian.Uint64(sum[:8])
}

func pushNonDirPrefix(stack [][]byte, p []byte) [][]byte {
	pref := make([]byte, len(p)+1)
	copy(pref, p)
	pref[len(p)] = '/'
	return append(stack, pref)
}

func pruneAndCheckNonDir(relPath []byte, stack [][]byte) ([][]byte, bool) {
	kept := stack[:0]
	for _, pref := range stack {
		if bytes.HasPrefix(relPath, pref) {
			kept = append(kept, pref)
			return kept, true
		}
		if bytes.Compare(relPath, pref) < 0 {
			kept = append(kept, pref)
		}
	}
	return kept, false
}
