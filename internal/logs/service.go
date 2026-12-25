package logs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	stratalog "github.com/jklqw/strata/internal/log"
	"github.com/jklqw/strata/internal/sandbox"
)

// SandboxReader provides sandbox metadata and active sandbox enumeration.
type SandboxReader interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	List(ctx context.Context, filter sandbox.ListFilter) ([]*sandbox.Sandbox, error)
}

// Options configures the console log capture and query Service.
type Options struct {
	SandboxesDir   string
	Sandboxes      SandboxReader
	Audit          *AuditStore
	MaxFileBytes   int64
	MaxFiles       int
	MaxBytesPerSec int64
	BurstBytes     int64
	IngestInterval time.Duration
	Logger         *slog.Logger
}

type ingestCursor struct {
	mu      sync.Mutex
	offset  int64
	partial []byte
	lastMod time.Time
}

type logSub struct {
	id        uint64
	ch        chan LogEntry
	done      chan struct{}
	closeOnce sync.Once
}

func (ls *logSub) closeDone() {
	ls.closeOnce.Do(func() {
		close(ls.done)
	})
}

// Service captures, redacts, flood-protects, rotates, queries, and streams sandbox console logs.
type Service struct {
	sandboxesDir   string
	sandboxes      SandboxReader
	audit          *AuditStore
	rotator        *RotatingStore
	ingestInterval time.Duration
	logger         *slog.Logger

	curMu   sync.Mutex
	cursors map[string]*ingestCursor

	subMu      sync.Mutex
	subsClosed bool
	nextSubID  uint64
	subs       map[string]map[uint64]*logSub

	loopMu   sync.Mutex
	closed   bool
	closedCh chan struct{}
	wg       sync.WaitGroup
}

// NewService constructs a host-side console log capture & query Service.
func NewService(opts Options) (*Service, error) {
	if opts.Sandboxes == nil || opts.SandboxesDir == "" {
		return nil, errors.New("logs service requires sandboxes store and sandboxes directory")
	}
	interval := opts.IngestInterval
	if interval <= 0 {
		interval = DefaultIngestInterval
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	rotator := NewRotatingStore(RotatingOptions{
		MaxFileBytes: opts.MaxFileBytes,
		MaxFiles:     opts.MaxFiles,
		MaxBytesSec:  opts.MaxBytesPerSec,
		BurstBytes:   opts.BurstBytes,
	})
	return &Service{
		sandboxesDir:   opts.SandboxesDir,
		sandboxes:      opts.Sandboxes,
		audit:          opts.Audit,
		rotator:        rotator,
		ingestInterval: interval,
		logger:         logger,
		cursors:        make(map[string]*ingestCursor),
		subs:           make(map[string]map[uint64]*logSub),
		closedCh:       make(chan struct{}),
	}, nil
}

// Audit returns the configured SQLite AuditStore, if any.
func (s *Service) Audit() *AuditStore {
	return s.audit
}

// StartLoop starts background ingestion of running sandboxes' console.log files.
func (s *Service) StartLoop(ctx context.Context) {
	s.loopMu.Lock()
	if s.closed {
		s.loopMu.Unlock()
		return
	}
	s.wg.Add(1)
	s.loopMu.Unlock()

	go func() {
		defer s.wg.Done()
		t := time.NewTicker(s.ingestInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.closedCh:
				return
			case <-t.C:
				scanCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				s.ingestActiveSandboxes(scanCtx)
				cancel()
			}
		}
	}()
}

// Close stops background ingestion and closes active follow subscribers.
func (s *Service) Close() error {
	s.loopMu.Lock()
	if !s.closed {
		s.closed = true
		close(s.closedCh)
	}
	s.loopMu.Unlock()
	s.wg.Wait()

	s.subMu.Lock()
	s.subsClosed = true
	for _, m := range s.subs {
		for _, sub := range m {
			sub.closeDone()
		}
	}
	s.subs = make(map[string]map[uint64]*logSub)
	s.subMu.Unlock()
	return nil
}

// OnSandboxStop flushes remaining console.log output, resets flood/cursor state,
// and keeps captured archives intact (registered as Controller stop hook).
func (s *Service) OnSandboxStop(sandboxID string) {
	_ = s.ingestSandbox(sandboxID, true)
	s.rotator.ResetSandbox(sandboxID)
}

func (s *Service) ingestActiveSandboxes(ctx context.Context) {
	list, err := s.sandboxes.List(ctx, sandbox.ListFilter{})
	if err != nil {
		return
	}
	for _, sb := range list {
		if sb != nil && (sb.State == sandbox.StateRunning || sb.State == sandbox.StateStarting || sb.State == sandbox.StateStopping) {
			_ = s.ingestSandbox(sb.ID, false)
		}
	}
}

func (s *Service) logDirFor(sandboxID string) string {
	return filepath.Join(s.sandboxesDir, sandboxID, "logs")
}

func (s *Service) getCursor(sandboxID string) *ingestCursor {
	s.curMu.Lock()
	defer s.curMu.Unlock()
	c := s.cursors[sandboxID]
	if c == nil {
		c = &ingestCursor{}
		s.cursors[sandboxID] = c
	}
	return c
}

func (s *Service) ingestSandbox(sandboxID string, flushPartial bool) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	cur := s.getCursor(sandboxID)
	cur.mu.Lock()
	defer cur.mu.Unlock()

	logDir := s.logDirFor(sandboxID)
	maxRaw := s.rotator.maxFileBytes
	data, nextOff, didTrunc, err := readDeltaBeneath(logDir, cur.offset, maxRaw)
	if err != nil {
		return err
	}
	if didTrunc {
		cur.offset = 0
	} else {
		cur.offset = nextOff
	}

	if len(data) > 0 {
		cur.lastMod = time.Now().UTC()
		cur.partial = append(cur.partial, data...)
	}

	var lines []string
	for {
		idx := bytes.IndexByte(cur.partial, '\n')
		if idx < 0 {
			break
		}
		line := string(cur.partial[:idx])
		lines = append(lines, line)
		cur.partial = cur.partial[idx+1:]
		if len(cur.partial) == 0 {
			cur.partial = nil
		}
	}
	const maxLineChunk = 32 * 1024
	for len(cur.partial) > maxLineChunk {
		lines = append(lines, string(cur.partial[:maxLineChunk]))
		cur.partial = cur.partial[maxLineChunk:]
	}
	if len(cur.partial) > 0 && (flushPartial || (!cur.lastMod.IsZero() && time.Since(cur.lastMod) >= 250*time.Millisecond)) {
		lines = append(lines, string(cur.partial))
		cur.partial = nil
	}

	if len(lines) == 0 {
		return nil
	}

	// AppendLines performs secret redaction, flood throttling, and rotation.
	if err := s.rotator.AppendLines(sandboxID, logDir, lines); err != nil {
		return err
	}

	s.subMu.Lock()
	hasSubs := len(s.subs[sandboxID]) > 0
	s.subMu.Unlock()
	if !hasSubs {
		return nil
	}

	now := time.Now().UTC()
	out := make([]LogEntry, 0, len(lines))
	for _, l := range lines {
		out = append(out, LogEntry{
			TS:   now,
			Line: stratalog.RedactText(l),
		})
	}
	s.publish(sandboxID, out)
	return nil
}

// subscribe registers a follow subscriber under subMu.
//
// Channel ownership invariant:
//   - sub.ch is NEVER closed; GC reclaims buffered channels once unreferenced.
//   - sub.done is owned exclusively by unsub/Close via sub.closeDone (sync.Once),
//     which runs only after deleting sub from s.subs under s.subMu.
//   - publish holds s.subMu while performing non-blocking sends into active
//     subscribers' channels, so no send can race with removal or ever panic on a
//     closed channel.
func (s *Service) subscribe(sandboxID string) (*logSub, func()) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if s.subsClosed {
		sub := &logSub{
			ch:   make(chan LogEntry),
			done: make(chan struct{}),
		}
		sub.closeDone()
		return sub, func() {}
	}
	s.nextSubID++
	sub := &logSub{
		id:   s.nextSubID,
		ch:   make(chan LogEntry, 256),
		done: make(chan struct{}),
	}
	m := s.subs[sandboxID]
	if m == nil {
		m = make(map[uint64]*logSub)
		s.subs[sandboxID] = m
	}
	m[sub.id] = sub
	unsub := func() {
		s.subMu.Lock()
		defer s.subMu.Unlock()
		if mm := s.subs[sandboxID]; mm != nil {
			if existing, ok := mm[sub.id]; ok {
				delete(mm, sub.id)
				existing.closeDone()
			}
			if len(mm) == 0 {
				delete(s.subs, sandboxID)
			}
		} else {
			sub.closeDone()
		}
	}
	return sub, unsub
}

func (s *Service) publish(sandboxID string, entries []LogEntry) {
	if len(entries) == 0 {
		return
	}
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if s.subsClosed {
		return
	}
	m := s.subs[sandboxID]
	if len(m) == 0 {
		return
	}
	for _, sub := range m {
		for _, ent := range entries {
			select {
			case sub.ch <- ent:
			case <-sub.done:
			default:
				// Never block console log ingestion on slow follow clients.
			}
		}
	}
}

// Query ingests pending console output and returns historical redacted log entries.
func (s *Service) Query(ctx context.Context, sandboxID string, q QueryOptions) (*Response, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return nil, err
	}
	if _, err := s.sandboxes.Get(ctx, sandboxID); err != nil {
		return nil, err
	}
	if err := s.ingestSandbox(sandboxID, true); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	entries, truncated, err := s.rotator.ReadEntries(s.logDirFor(sandboxID), q)
	if err != nil {
		return nil, err
	}
	return &Response{
		SandboxID: sandboxID,
		Entries:   entries,
		Truncated: truncated,
	}, nil
}

// Follow streams matching historical entries and then live redacted entries until ctx is done.
func (s *Service) Follow(ctx context.Context, sandboxID string, q QueryOptions, emit func(LogEntry) error) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	if _, err := s.sandboxes.Get(ctx, sandboxID); err != nil {
		return err
	}

	sub, unsub := s.subscribe(sandboxID)
	defer unsub()

	resp, err := s.Query(ctx, sandboxID, q)
	if err != nil {
		return err
	}
	for _, ent := range resp.Entries {
		if q.HasSince && ent.TS.Before(q.Since) {
			continue
		}
		if err := emit(ent); err != nil {
			return err
		}
	}

	// Poll ingest periodically while subscribed in case StartLoop is off (e.g. unit tests) or at slower interval.
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.closedCh:
			return nil
		case <-sub.done:
			return nil
		case ent := <-sub.ch:
			if q.HasSince && ent.TS.Before(q.Since) {
				continue
			}
			if err := emit(ent); err != nil {
				return err
			}
		case <-poll.C:
			_ = s.ingestSandbox(sandboxID, false)
		}
	}
}
