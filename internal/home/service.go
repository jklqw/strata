package home

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/sandbox"
)

// Service provides rooted, daemon-mediated operations on sandbox home directories (§9.8).
type Service struct {
	sandboxesDir        string
	sandboxes           SandboxProvider
	quota               QuotaController
	fsLocks             sandbox.FSWriterLocker
	writeTracker        sandbox.FSWriteTracker
	restoreChecker      sandbox.RestoreActivityChecker
	maxFileBytes        int64
	defaultTreePageSize int
	maxTreePageSize     int
	maxDepth            int
	maxDeleteEntries    int
	eventsDebounce      time.Duration
	eventsMaxWatches    int
	eventsQueueSize     int
	logger              *slog.Logger
	autoThaw            func(ctx context.Context, sandboxID string) error
}

// SetAutoThaw registers an optional callback that thaws a paused sandbox before Home API access.
func (s *Service) SetAutoThaw(fn func(ctx context.Context, sandboxID string) error) {
	s.autoThaw = fn
}

// NewService constructs a Home service validating required options and applying safe caps.
func NewService(opts Options) (*Service, error) {
	if strings.TrimSpace(opts.SandboxesDir) == "" {
		return nil, errors.New("sandboxes directory is required")
	}
	if opts.Sandboxes == nil {
		return nil, errors.New("sandbox provider is required")
	}
	maxFile := opts.MaxFileBytes
	if maxFile <= 0 {
		maxFile = DefaultMaxFileBytes
	}
	defPage := opts.DefaultTreePageSize
	if defPage <= 0 {
		defPage = DefaultTreePageSize
	}
	maxPage := opts.MaxTreePageSize
	if maxPage <= 0 {
		maxPage = DefaultMaxTreePageSize
	}
	if defPage > maxPage {
		defPage = maxPage
	}
	maxDepth := opts.MaxDepth
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	maxDel := opts.MaxDeleteEntries
	if maxDel <= 0 {
		maxDel = DefaultMaxDeleteEntries
	}
	debounce := opts.EventsDebounce
	if debounce <= 0 {
		debounce = DefaultEventsDebounce
	}
	maxWatches := opts.EventsMaxWatches
	if maxWatches <= 0 {
		maxWatches = DefaultEventsMaxWatches
	}
	qSize := opts.EventsQueueSize
	if qSize <= 0 {
		qSize = DefaultEventsQueueSize
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	fsLocks := opts.FSLocks
	writeTracker := opts.WriteTracker
	if fsLocks == nil {
		if fl, ok := opts.Sandboxes.(sandbox.FSWriterLocker); ok {
			fsLocks = fl
		}
	}
	if writeTracker == nil {
		if wt, ok := opts.Sandboxes.(sandbox.FSWriteTracker); ok {
			writeTracker = wt
		}
	}
	if fsLocks == nil || writeTracker == nil {
		localLocks := sandbox.NewFSWriterLocks()
		if fsLocks == nil {
			fsLocks = localLocks
		}
		if writeTracker == nil {
			writeTracker = localLocks
		}
	}
	restoreChecker := opts.RestoreChecker
	if restoreChecker == nil {
		if rc, ok := opts.Sandboxes.(sandbox.RestoreActivityChecker); ok {
			restoreChecker = rc
		}
	}

	return &Service{
		sandboxesDir:        filepath.Clean(opts.SandboxesDir),
		sandboxes:           opts.Sandboxes,
		quota:               opts.Quota,
		fsLocks:             fsLocks,
		writeTracker:        writeTracker,
		restoreChecker:      restoreChecker,
		maxFileBytes:        maxFile,
		defaultTreePageSize: defPage,
		maxTreePageSize:     maxPage,
		maxDepth:            maxDepth,
		maxDeleteEntries:    maxDel,
		eventsDebounce:      debounce,
		eventsMaxWatches:    maxWatches,
		eventsQueueSize:     qSize,
		logger:              logger,
	}, nil
}

// MaxFileBytes returns the maximum upload/download byte cap enforced by the Home API.
func (s *Service) MaxFileBytes() int64 {
	return s.maxFileBytes
}

func (s *Service) resolveSandbox(ctx context.Context, sandboxID string) (*sandbox.Sandbox, error) {
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		return nil, err
	}
	switch sb.State {
	case sandbox.StatePaused:
		if s.autoThaw != nil {
			if tErr := s.autoThaw(ctx, sandboxID); tErr == nil {
				sb.State = sandbox.StateRunning
			}
		}
	case sandbox.StateCold, sandbox.StateEvicting, sandbox.StateHydrating:
		return nil, fmt.Errorf("%w: sandbox %s is in state %s", ErrHydrateRequired, sandboxID, sb.State)
	case sandbox.StateDeleted, sandbox.StateDeleting, sandbox.StateCreating:
		return nil, fmt.Errorf("%w: sandbox %s is in state %s", ErrSandboxConflict, sandboxID, sb.State)
	}
	if string(sb.State) == "restoring" {
		return nil, fmt.Errorf("%w: sandbox %s is restoring", ErrSandboxConflict, sandboxID)
	}
	if s.restoreChecker != nil {
		active, rErr := s.restoreChecker.HasActiveRestore(ctx, sandboxID)
		if rErr != nil {
			return nil, rErr
		}
		if active {
			return nil, fmt.Errorf("%w: sandbox %s has an active restore in progress", ErrSandboxConflict, sandboxID)
		}
	}
	return sb, nil
}

func mappedOwner(sb *sandbox.Sandbox) (int, int) {
	if sb == nil || os.Geteuid() != 0 || sb.UsernsUIDBase == 0 {
		return -1, -1
	}
	id := int(sb.UsernsUIDBase + sb.UID)
	return id, id
}

func (s *Service) touchActivity(ctx context.Context, sandboxID string) {
	if err := s.sandboxes.TouchActivity(ctx, sandboxID, time.Now().UTC()); err != nil {
		s.logger.Debug("touch activity after home operation failed",
			slog.String("sandbox_id", sandboxID),
			slog.String("err", err.Error()),
		)
	}
}

// ListTree walks a sandbox's home directory with descriptor-rooted openat2 and deterministic cursor paging.
func (s *Service) ListTree(ctx context.Context, sandboxID string, opts TreeOptions) (TreeResponse, error) {
	if _, err := s.resolveSandbox(ctx, sandboxID); err != nil {
		return TreeResponse{}, err
	}
	depthCap := s.maxDepth
	if opts.MaxDepth > 0 && opts.MaxDepth < depthCap {
		depthCap = opts.MaxDepth
	}
	prefixSegs, prefixRel, err := NormalizePrefix(opts.Prefix, s.maxDepth)
	if err != nil {
		return TreeResponse{}, err
	}
	cursorSegs, err := DecodeCursor(opts.Cursor, s.maxDepth)
	if err != nil {
		return TreeResponse{}, err
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = s.defaultTreePageSize
	}
	if limit > s.maxTreePageSize {
		limit = s.maxTreePageSize
	}
	resp, err := listTreeLinux(s.sandboxesDir, sandboxID, prefixSegs, prefixRel, cursorSegs, limit, depthCap, opts.Recursive)
	if err != nil {
		return TreeResponse{}, err
	}
	s.touchActivity(ctx, sandboxID)
	return resp, nil
}

// OpenRead opens a regular file inside a sandbox's home directory for streaming GET.
func (s *Service) OpenRead(ctx context.Context, sandboxID, relPath, rangeHeader, ifNoneMatch string) (*openedReadFile, bool, error) {
	if _, err := s.resolveSandbox(ctx, sandboxID); err != nil {
		return nil, false, err
	}
	segs, cleanRel, err := ValidateRelativePath(relPath, false, s.maxDepth)
	if err != nil {
		return nil, false, err
	}
	rf, notMod, err := openReadFileLinux(s.sandboxesDir, sandboxID, segs, cleanRel, rangeHeader, ifNoneMatch, s.maxFileBytes)
	if err != nil {
		return rf, false, err
	}
	s.touchActivity(ctx, sandboxID)
	return rf, notMod, nil
}

// PutFile atomically streams an uploaded file into a hidden staging file in the target directory and renames it.
func (s *Service) PutFile(ctx context.Context, sandboxID, relPath string, body io.Reader, opts PutOptions) (FileMeta, error) {
	unlockFS := s.fsLocks.RLockFSWriter(sandboxID)
	defer unlockFS()

	sb, err := s.resolveSandbox(ctx, sandboxID)
	if err != nil {
		return FileMeta{}, err
	}
	segs, cleanRel, err := ValidateRelativePath(relPath, false, s.maxDepth)
	if err != nil {
		return FileMeta{}, err
	}
	if s.quota != nil {
		if qErr := s.quota.BeforeWrite(ctx, sb); qErr != nil {
			var qe interface{ QuotaExceeded() bool }
			if errors.As(qErr, &qe) && qe.QuotaExceeded() {
				return FileMeta{}, fmt.Errorf("%w: %w", ErrQuotaExceeded, qErr)
			}
			return FileMeta{}, qErr
		}
		defer s.quota.AfterMutation(context.WithoutCancel(ctx), sandboxID)
	}
	uid, gid := mappedOwner(sb)
	meta, err := writeFileLinux(s.sandboxesDir, sandboxID, segs, cleanRel, uid, gid, body, opts, s.maxFileBytes)
	if err != nil {
		return FileMeta{}, err
	}
	if s.writeTracker != nil {
		s.writeTracker.MarkFSWrite(sandboxID)
	}
	s.touchActivity(ctx, sandboxID)
	return meta, nil
}

// Delete removes a file, symlink, empty directory, or bounded recursive directory inside home.
func (s *Service) Delete(ctx context.Context, sandboxID, relPath string, recursive bool) (DeleteResult, error) {
	unlockFS := s.fsLocks.RLockFSWriter(sandboxID)
	defer unlockFS()

	if _, err := s.resolveSandbox(ctx, sandboxID); err != nil {
		return DeleteResult{}, err
	}
	segs, cleanRel, err := ValidateRelativePath(relPath, false, s.maxDepth)
	if err != nil {
		return DeleteResult{}, err
	}
	res, err := deletePathLinux(s.sandboxesDir, sandboxID, segs, cleanRel, recursive, s.maxDepth, s.maxDeleteEntries)
	if err != nil {
		return DeleteResult{}, err
	}
	if s.writeTracker != nil {
		s.writeTracker.MarkFSWrite(sandboxID)
	}
	if s.quota != nil {
		s.quota.AfterMutation(context.WithoutCancel(ctx), sandboxID)
	}
	s.touchActivity(ctx, sandboxID)
	return res, nil
}

// Move atomically renames a file or directory inside a sandbox home tree using renameat2.
func (s *Service) Move(ctx context.Context, sandboxID string, req MoveRequest) (MoveResponse, error) {
	unlockFS := s.fsLocks.RLockFSWriter(sandboxID)
	defer unlockFS()

	sb, err := s.resolveSandbox(ctx, sandboxID)
	if err != nil {
		return MoveResponse{}, err
	}
	srcSegs, srcRel, err := ValidateRelativePath(req.From, false, s.maxDepth)
	if err != nil {
		return MoveResponse{}, err
	}
	dstSegs, dstRel, err := ValidateRelativePath(req.To, false, s.maxDepth)
	if err != nil {
		return MoveResponse{}, err
	}
	uid, gid := mappedOwner(sb)
	res, err := movePathLinux(s.sandboxesDir, sandboxID, srcSegs, srcRel, dstSegs, dstRel, uid, gid, req)
	if err != nil {
		return MoveResponse{}, err
	}
	if s.writeTracker != nil {
		s.writeTracker.MarkFSWrite(sandboxID)
	}
	s.touchActivity(ctx, sandboxID)
	return res, nil
}

// WatchEvents starts an inotify-backed debounced change stream for a sandbox's home directory.
func (s *Service) WatchEvents(ctx context.Context, sandboxID string) (<-chan WatchEvent, error) {
	if _, err := s.resolveSandbox(ctx, sandboxID); err != nil {
		return nil, err
	}
	ch, err := watchEventsLinux(
		ctx,
		s.sandboxesDir,
		sandboxID,
		s.eventsDebounce,
		s.maxDepth,
		s.eventsMaxWatches,
		s.eventsQueueSize,
	)
	if err != nil {
		return nil, err
	}
	s.touchActivity(ctx, sandboxID)
	return ch, nil
}

// CleanupTempFiles removes abandoned .strata-tmp-* staging files left behind in home/ after crashes.
func (s *Service) CleanupTempFiles(ctx context.Context, sandboxID string) (int, error) {
	unlockFS := s.fsLocks.RLockFSWriter(sandboxID)
	defer unlockFS()
	if _, err := s.resolveSandbox(ctx, sandboxID); err != nil {
		if errors.Is(err, ErrHydrateRequired) || errors.Is(err, ErrSandboxConflict) || errors.Is(err, sandbox.ErrNotFound) {
			return 0, nil
		}
		return 0, err
	}
	return cleanupTempFilesLinux(s.sandboxesDir, sandboxID, s.maxDepth)
}

// CleanupAllTempFiles scans warm sandboxes under SandboxesDir and removes stale staging files.
func (s *Service) CleanupAllTempFiles(ctx context.Context) (int, error) {
	entries, err := os.ReadDir(s.sandboxesDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	total := 0
	for _, ent := range entries {
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
		if !ent.IsDir() {
			continue
		}
		if err := sandbox.ValidateID(ent.Name()); err != nil {
			continue
		}
		n, cleanErr := cleanupTempFilesLinux(s.sandboxesDir, ent.Name(), s.maxDepth)
		total += n
		if cleanErr != nil {
			s.logger.Warn("home staging cleanup failed",
				slog.String("sandbox_id", ent.Name()),
				slog.String("err", cleanErr.Error()),
			)
		}
	}
	return total, nil
}
