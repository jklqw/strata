package logs

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	stratalog "github.com/jklqw/strata/internal/log"
)

const (
	capturedBaseName = "captured.jsonl"
	rawConsoleName   = "console.log"
)

// RotatingStore manages host-only, secret-redacted, flood-protected, size/count-bounded
// console log archives inside a sandbox's host logs directory.
type RotatingStore struct {
	maxFileBytes int64
	maxFiles     int
	ratePerSec   int64
	burstBytes   int64
	nowFn        func() time.Time

	mu      sync.Mutex
	buckets map[string]*floodBucket
}

type floodBucket struct {
	tokens    float64
	last      time.Time
	dropped   int64
	noticeDue bool
}

// RotatingOptions configures a RotatingStore.
type RotatingOptions struct {
	MaxFileBytes int64
	MaxFiles     int
	MaxBytesSec  int64
	BurstBytes   int64
	Now          func() time.Time
}

// NewRotatingStore constructs a RotatingStore with safe bounded defaults.
func NewRotatingStore(opts RotatingOptions) *RotatingStore {
	maxB := opts.MaxFileBytes
	if maxB <= 0 {
		maxB = DefaultMaxFileBytes
	}
	maxF := opts.MaxFiles
	if maxF <= 0 {
		maxF = DefaultMaxFiles
	}
	rate := opts.MaxBytesSec
	if rate <= 0 {
		rate = DefaultMaxBytesPerSec
	}
	burst := opts.BurstBytes
	if burst <= 0 {
		burst = DefaultIngestBurstBytes
	}
	if burst < maxB {
		burst = maxB
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &RotatingStore{
		maxFileBytes: maxB,
		maxFiles:     maxF,
		ratePerSec:   rate,
		burstBytes:   burst,
		nowFn:        nowFn,
		buckets:      make(map[string]*floodBucket),
	}
}

// AppendLines redacts, flood-checks, timestamps, and appends lines into <logDir>/captured.jsonl
// with size-based and file-count rotation.
func (rs *RotatingStore) AppendLines(sandboxID, logDir string, lines []string) error {
	if len(lines) == 0 {
		return nil
	}
	dir, err := openLogDir(logDir)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()

	rs.mu.Lock()
	b := rs.buckets[sandboxID]
	now := rs.nowFn().UTC()
	if b == nil {
		b = &floodBucket{tokens: float64(rs.burstBytes), last: now}
		rs.buckets[sandboxID] = b
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * float64(rs.ratePerSec)
			if b.tokens > float64(rs.burstBytes) {
				b.tokens = float64(rs.burstBytes)
			}
			b.last = now
		}
	}

	var toWrite []LogEntry
	for _, rawLine := range lines {
		clean := strings.TrimRight(rawLine, "\r\n")
		redacted := stratalog.RedactText(clean)
		cost := float64(len(redacted) + 1)
		if cost < 1 {
			cost = 1
		}
		if b.tokens >= cost {
			b.tokens -= cost
			if b.noticeDue && b.dropped > 0 {
				toWrite = append(toWrite, LogEntry{
					TS:   now,
					Line: fmt.Sprintf("[strata: console log flood-protected; %d bytes dropped]", b.dropped),
				})
				b.dropped = 0
				b.noticeDue = false
			}
			toWrite = append(toWrite, LogEntry{TS: now, Line: redacted})
		} else {
			b.dropped += int64(len(redacted) + 1)
			b.noticeDue = true
		}
	}
	if len(toWrite) == 0 && b.noticeDue && b.dropped > 0 && b.tokens >= 64 {
		b.tokens -= 64
		toWrite = append(toWrite, LogEntry{
			TS:   now,
			Line: fmt.Sprintf("[strata: console log flood-protected; %d bytes dropped]", b.dropped),
		})
		b.dropped = 0
		b.noticeDue = false
	}
	rs.mu.Unlock()

	if len(toWrite) == 0 {
		return nil
	}

	return rs.writeEntriesBeneath(dir, toWrite)
}

func (rs *RotatingStore) writeEntriesBeneath(dir *os.File, entries []LogEntry) error {
	for _, ent := range entries {
		raw, err := json.Marshal(ent)
		if err != nil {
			continue
		}
		raw = append(raw, '\n')

		f, err := openBeneath(dir, capturedBaseName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("open %s: %w", capturedBaseName, err)
		}
		st, sErr := f.Stat()
		if sErr == nil && st.Size()+int64(len(raw)) > rs.maxFileBytes && st.Size() > 0 {
			_ = f.Close()
			if rErr := rs.rotateBeneath(dir); rErr != nil {
				return rErr
			}
			f, err = openBeneath(dir, capturedBaseName, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				return fmt.Errorf("reopen %s after rotate: %w", capturedBaseName, err)
			}
		}
		_, wErr := f.Write(raw)
		_ = f.Close()
		if wErr != nil {
			return fmt.Errorf("write %s: %w", capturedBaseName, wErr)
		}
	}
	return nil
}

func (rs *RotatingStore) rotateBeneath(dir *os.File) error {
	if rs.maxFiles <= 1 {
		_ = unlinkBeneath(dir, capturedBaseName)
		return nil
	}
	oldest := fmt.Sprintf("%s.%d", capturedBaseName, rs.maxFiles-1)
	_ = unlinkBeneath(dir, oldest)
	for i := rs.maxFiles - 2; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", capturedBaseName, i)
		dst := fmt.Sprintf("%s.%d", capturedBaseName, i+1)
		_ = renameBeneath(dir, src, dst)
	}
	_ = renameBeneath(dir, capturedBaseName, capturedBaseName+".1")
	return nil
}

// ReadEntries reads all retained redacted LogEntries oldest-to-newest across rotated segments,
// applying optional Since and Tail filters.
func (rs *RotatingStore) ReadEntries(logDir string, q QueryOptions) ([]LogEntry, bool, error) {
	dir, err := openDirRootNoSymlinks(logDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []LogEntry{}, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = dir.Close() }()

	var segs []string
	for i := rs.maxFiles - 1; i >= 1; i-- {
		segs = append(segs, capturedBaseName+"."+strconv.Itoa(i))
	}
	segs = append(segs, capturedBaseName)

	var all []LogEntry
	for _, seg := range segs {
		f, oErr := openBeneath(dir, seg, os.O_RDONLY, 0)
		if oErr != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 8192), 512*1024)
		for sc.Scan() {
			var ent LogEntry
			if jErr := json.Unmarshal(sc.Bytes(), &ent); jErr != nil {
				continue
			}
			ent.Line = stratalog.RedactText(ent.Line)
			if q.HasSince && ent.TS.Before(q.Since) {
				continue
			}
			all = append(all, ent)
		}
		_ = f.Close()
	}

	if all == nil {
		all = []LogEntry{}
	}

	tail := q.Tail
	if !q.HasTail {
		tail = DefaultTailLines
	}
	truncated := false
	if tail > 0 && len(all) > tail {
		all = all[len(all)-tail:]
		truncated = true
	} else if len(all) > MaxTailLines {
		all = all[len(all)-MaxTailLines:]
		truncated = true
	}
	return all, truncated, nil
}

// ResetSandbox clears in-memory flood state when a sandbox stops/purges.
func (rs *RotatingStore) ResetSandbox(sandboxID string) {
	rs.mu.Lock()
	delete(rs.buckets, sandboxID)
	rs.mu.Unlock()
}

func openLogDir(logDir string) (*os.File, error) {
	if err := os.MkdirAll(logDir, 0o700); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	return openDirRootNoSymlinks(logDir)
}

func readDeltaBeneath(logDir string, offset int64, maxRead int64) (data []byte, fileSize int64, didTruncate bool, err error) {
	dir, err := openDirRootNoSymlinks(logDir)
	if err != nil {
		return nil, 0, false, err
	}
	defer func() { _ = dir.Close() }()

	f, err := openBeneath(dir, rawConsoleName, os.O_RDWR, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, false, nil
		}
		return nil, 0, false, err
	}
	defer func() { _ = f.Close() }()

	st, err := f.Stat()
	if err != nil {
		return nil, 0, false, err
	}
	sz := st.Size()
	if sz < offset {
		offset = 0
	}
	if sz == offset {
		return nil, sz, false, nil
	}
	if _, sErr := f.Seek(offset, io.SeekStart); sErr != nil {
		return nil, sz, false, sErr
	}
	toRead := sz - offset
	if maxRead > 0 && toRead > maxRead {
		toRead = maxRead
	}
	buf := make([]byte, toRead)
	n, rErr := io.ReadFull(f, buf)
	if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
		return nil, sz, false, rErr
	}
	data = buf[:n]
	nextPos := offset + int64(n)
	// Truncate the raw staging file only once we've caught up past maxRead/threshold,
	// preserving append-mode writes cleanly without breaking strata-init's open FD.
	if maxRead > 0 && nextPos >= maxRead && nextPos == sz {
		if tErr := ftruncateFile(f, 0); tErr == nil {
			didTruncate = true
			nextPos = 0
		}
	}
	return data, nextPos, didTruncate, nil
}
