//go:build linux

package home

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

const inotifyWatchMask = unix.IN_CREATE |
	unix.IN_DELETE |
	unix.IN_MODIFY |
	unix.IN_CLOSE_WRITE |
	unix.IN_MOVED_FROM |
	unix.IN_MOVED_TO |
	unix.IN_DELETE_SELF |
	unix.IN_MOVE_SELF |
	unix.IN_ATTRIB |
	unix.IN_ONLYDIR |
	unix.IN_EXCL_UNLINK

func watchEventsLinux(
	ctx context.Context,
	sandboxesDir, sandboxID string,
	debounce time.Duration,
	maxDepth, maxWatches, queueSize int,
) (<-chan WatchEvent, error) {
	homeFD, err := openHomeRoot(sandboxesDir, sandboxID)
	if err != nil {
		return nil, err
	}

	inoFD, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		_ = unix.Close(homeFD)
		return nil, err
	}

	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_NONBLOCK|unix.O_CLOEXEC); err != nil {
		_ = unix.Close(inoFD)
		_ = unix.Close(homeFD)
		return nil, err
	}

	w := &inotifyWatcher{
		homeFD:     homeFD,
		inoFD:      inoFD,
		wakeR:      pipeFDs[0],
		wakeW:      pipeFDs[1],
		debounce:   debounce,
		maxDepth:   maxDepth,
		maxWatches: maxWatches,
		queueSize:  queueSize,
		wdToRel:    make(map[int32]string),
		relToWD:    make(map[string]int32),
		pending:    make(map[string]FileChangeEvent),
		out:        make(chan WatchEvent, 32),
	}

	limitHit, err := w.addTreeWatches(homeFD, "", 0)
	if err != nil {
		w.closeFDs()
		return nil, err
	}

	go w.run(ctx, limitHit)
	return w.out, nil
}

type inotifyWatcher struct {
	homeFD     int
	inoFD      int
	wakeR      int
	wakeW      int
	debounce   time.Duration
	maxDepth   int
	maxWatches int
	queueSize  int
	wdToRel    map[int32]string
	relToWD    map[string]int32
	pending    map[string]FileChangeEvent
	out        chan WatchEvent
}

func (w *inotifyWatcher) closeFDs() {
	_ = unix.Close(w.wakeR)
	_ = unix.Close(w.wakeW)
	_ = unix.Close(w.inoFD)
	_ = unix.Close(w.homeFD)
}

func (w *inotifyWatcher) addWatchFD(dirFD int, rel string) (bool, error) {
	if _, exists := w.relToWD[rel]; exists {
		return false, nil
	}
	if w.maxWatches > 0 && len(w.wdToRel) >= w.maxWatches {
		return true, nil
	}
	wdInt, err := unix.InotifyAddWatch(w.inoFD, fmt.Sprintf("/proc/self/fd/%d", dirFD), inotifyWatchMask)
	if err != nil {
		if errors.Is(err, unix.ENOSPC) {
			return true, nil
		}
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return false, nil
		}
		return false, err
	}
	if wdInt < 0 || wdInt > math.MaxInt32 {
		return false, fmt.Errorf("inotify watch descriptor out of range: %d", wdInt)
	}
	wd := int32(wdInt) // #nosec G115 -- range validated above
	w.wdToRel[wd] = rel
	w.relToWD[rel] = wd
	return false, nil
}

func (w *inotifyWatcher) addTreeWatches(dirFD int, dirRel string, depth int) (bool, error) {
	limitHit, err := w.addWatchFD(dirFD, dirRel)
	if err != nil || limitHit {
		return limitHit, err
	}
	if w.maxDepth > 0 && depth >= w.maxDepth {
		return false, nil
	}
	names, err := readDirNamesDup(dirFD)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	for _, name := range names {
		if IsTempName(name) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(dirFD, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			continue
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFDIR {
			continue
		}
		subFD, openErr := unix.Openat2(dirFD, name, &unix.OpenHow{
			Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if openErr != nil {
			continue
		}
		rel := name
		if dirRel != "" {
			rel = dirRel + "/" + name
		}
		childLimit, walkErr := w.addTreeWatches(subFD, rel, depth+1)
		_ = unix.Close(subFD)
		if walkErr != nil {
			return false, walkErr
		}
		if childLimit {
			return true, nil
		}
	}
	return false, nil
}

func (w *inotifyWatcher) run(ctx context.Context, initialLimitHit bool) {
	defer close(w.out)
	defer w.closeFDs()

	// Closing wakeW wakes unix.Poll immediately upon context cancellation.
	stopDone := make(chan struct{})
	defer close(stopDone)
	go func() {
		select {
		case <-ctx.Done():
			_, _ = unix.Write(w.wakeW, []byte{1})
		case <-stopDone:
		}
	}()

	if initialLimitHit {
		w.emit(ctx, WatchEvent{
			Type:   "resync_required",
			Reason: "watch_limit_exceeded",
			At:     time.Now().UTC(),
		})
	}

	rawBuf := make([]byte, 32*1024)
	var flushDeadline time.Time

	for {
		if ctx.Err() != nil {
			return
		}

		timeoutMS := -1
		if len(w.pending) > 0 && !flushDeadline.IsZero() {
			rem := time.Until(flushDeadline)
			if rem <= 0 {
				w.flushPending(ctx)
				flushDeadline = time.Time{}
				continue
			}
			timeoutMS = int(rem.Milliseconds())
			if timeoutMS < 1 {
				timeoutMS = 1
			}
		}

		if w.inoFD < 0 || w.inoFD > math.MaxInt32 || w.wakeR < 0 || w.wakeR > math.MaxInt32 {
			return
		}
		pfds := []unix.PollFd{
			{Fd: int32(w.inoFD), Events: unix.POLLIN}, // #nosec G115 -- range validated above
			{Fd: int32(w.wakeR), Events: unix.POLLIN}, // #nosec G115 -- range validated above
		}
		nReady, pollErr := unix.Poll(pfds, timeoutMS)
		if errors.Is(pollErr, unix.EINTR) {
			continue
		}
		if pollErr != nil {
			return
		}
		if ctx.Err() != nil || (pfds[1].Revents&unix.POLLIN) != 0 {
			return
		}

		if nReady == 0 || (len(w.pending) > 0 && !flushDeadline.IsZero() && time.Now().After(flushDeadline)) {
			w.flushPending(ctx)
			flushDeadline = time.Time{}
			if nReady == 0 {
				continue
			}
		}

		if (pfds[0].Revents & unix.POLLIN) == 0 {
			continue
		}

		for {
			n, rErr := unix.Read(w.inoFD, rawBuf)
			if n > 0 {
				needResync, reason := w.parseEvents(rawBuf[:n])
				if needResync {
					clear(w.pending)
					flushDeadline = time.Time{}
					w.emit(ctx, WatchEvent{
						Type:   "resync_required",
						Reason: reason,
						At:     time.Now().UTC(),
					})
				} else if len(w.pending) > 0 && flushDeadline.IsZero() {
					flushDeadline = time.Now().Add(w.debounce)
				}
			}
			if rErr != nil {
				if errors.Is(rErr, unix.EAGAIN) || errors.Is(rErr, unix.EWOULDBLOCK) {
					break
				}
				return
			}
			if n == 0 {
				break
			}
		}
	}
}

func (w *inotifyWatcher) parseEvents(buf []byte) (bool, string) {
	const hdrSize = 16 // sizeof(struct inotify_event)
	off := 0
	for off+hdrSize <= len(buf) {
		evWd := int32(binary.NativeEndian.Uint32(buf[off : off+4])) // #nosec G115 -- kernel inotify_event.wd is signed 32-bit wire field
		evMask := binary.NativeEndian.Uint32(buf[off+4 : off+8])
		// cookie at [off+8 : off+12]
		evLen := binary.NativeEndian.Uint32(buf[off+12 : off+16])
		nameStart := off + hdrSize
		nameEnd := nameStart + int(evLen)
		if nameEnd > len(buf) || nameEnd < nameStart {
			break
		}
		off = nameEnd

		if (evMask & unix.IN_Q_OVERFLOW) != 0 {
			return true, "inotify_overflow"
		}

		dirRel, ok := w.wdToRel[evWd]
		if !ok {
			continue
		}

		if (evMask & unix.IN_IGNORED) != 0 {
			delete(w.wdToRel, evWd)
			if cur, found := w.relToWD[dirRel]; found && cur == evWd {
				delete(w.relToWD, dirRel)
			}
			continue
		}

		rawName := ""
		if evLen > 0 {
			rawName = strings.TrimRight(string(buf[nameStart:nameEnd]), "\x00")
		}
		if rawName != "" && IsTempName(rawName) {
			continue
		}

		rel := dirRel
		if rawName != "" {
			if dirRel != "" {
				rel = dirRel + "/" + rawName
			} else {
				rel = rawName
			}
		}
		if rel == "" {
			continue
		}

		isDir := (evMask & unix.IN_ISDIR) != 0
		if isDir && (evMask&(unix.IN_CREATE|unix.IN_MOVED_TO)) != 0 {
			// Safely traverse from homeFD using openat2 before adding watch; never follow symlinks.
			segs := strings.Split(rel, "/")
			if len(segs) <= w.maxDepth {
				subFD, openErr := openParentDir(w.homeFD, segs, false, 0, -1, -1)
				if openErr == nil {
					limitHit, _ := w.addTreeWatches(subFD, rel, len(segs))
					_ = unix.Close(subFD)
					if limitHit {
						return true, "watch_limit_exceeded"
					}
				}
			}
		}

		op := classifyInotifyOp(evMask)
		if _, exists := w.pending[rel]; !exists && w.queueSize > 0 && len(w.pending) >= w.queueSize {
			return true, "event_queue_overflow"
		}
		fe := FileChangeEvent{
			Path:  rel,
			Op:    op,
			IsDir: isDir,
		}
		if !utf8.ValidString(rel) {
			fe.RawPathBase64 = base64.StdEncoding.EncodeToString([]byte(rel))
		}
		w.pending[rel] = fe
	}
	return false, ""
}

func (w *inotifyWatcher) flushPending(ctx context.Context) {
	if len(w.pending) == 0 {
		return
	}
	batch := make([]FileChangeEvent, 0, len(w.pending))
	for _, ev := range w.pending {
		batch = append(batch, ev)
	}
	clear(w.pending)
	w.emit(ctx, WatchEvent{
		Type:   "change",
		Events: batch,
		At:     time.Now().UTC(),
	})
}

func (w *inotifyWatcher) emit(ctx context.Context, ev WatchEvent) {
	select {
	case w.out <- ev:
	default:
		// Slow subscriber: drain stale change events and signal resync_required if full.
		select {
		case <-ctx.Done():
			return
		case w.out <- ev:
		default:
			for {
				select {
				case <-w.out:
				default:
					select {
					case w.out <- WatchEvent{Type: "resync_required", Reason: "subscriber_backpressure", At: time.Now().UTC()}:
					default:
					}
					return
				}
			}
		}
	}
}

func classifyInotifyOp(mask uint32) string {
	switch {
	case (mask & unix.IN_CREATE) != 0:
		return "create"
	case (mask & (unix.IN_DELETE | unix.IN_DELETE_SELF)) != 0:
		return "delete"
	case (mask & (unix.IN_MOVED_TO | unix.IN_MOVED_FROM | unix.IN_MOVE_SELF)) != 0:
		return "move"
	case (mask & unix.IN_ATTRIB) != 0:
		return "chmod"
	default:
		return "write"
	}
}

var _ = os.ErrNotExist
