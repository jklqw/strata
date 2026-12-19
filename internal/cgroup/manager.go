package cgroup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/sandbox"
)

type oomWatcher struct {
	cancel context.CancelFunc
	handle *oomWatchHandle
}

// Manager manages per-sandbox Linux cgroups v2 scopes under <RootDir>/<Slice>/<sandbox_id>.scope,
// enforcing memory/swap/cpu/pids/io limits, freeze/thaw controls, daemon slice protection,
// and inotify memory.events OOM event publication (§9.5).
type Manager struct {
	rootDir        string
	slice          string
	daemonSlice    string
	dataDir        string
	bus            *events.Bus
	logger         *slog.Logger
	defaultIORBPS  int64
	defaultIOWBPS  int64
	defaultIORIOPS int64
	defaultIOWIOPS int64

	mu               sync.Mutex
	watchers         map[string]*oomWatcher
	oomHistory       *OOMHistoryStore
	oomCallback      func(OOMDiagnostic)
	daemonProtected  bool
	origDaemonCgroup string
	blockDevMajorMin string
	blockDevLookedUp bool
}

// NewManager validates options and initializes a cgroup v2 Manager.
func NewManager(opts Options) (*Manager, error) {
	rootDir := strings.TrimSpace(opts.RootDir)
	if rootDir == "" {
		rootDir = DefaultRootDir
	}
	slice := strings.TrimSpace(opts.Slice)
	if slice == "" {
		slice = DefaultSliceName
	}
	if err := validateSliceSegment(slice); err != nil {
		return nil, err
	}
	daemonSlice := strings.TrimSpace(opts.DaemonSlice)
	if daemonSlice == "" {
		daemonSlice = DefaultDaemonSliceName
	}
	if err := validateSliceSegment(daemonSlice); err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Manager{
		rootDir:        rootDir,
		slice:          slice,
		daemonSlice:    daemonSlice,
		dataDir:        strings.TrimSpace(opts.DataDir),
		bus:            opts.Bus,
		logger:         logger,
		defaultIORBPS:  opts.DefaultIORBPS,
		defaultIOWBPS:  opts.DefaultIOWBPS,
		defaultIORIOPS: opts.DefaultIORIOPS,
		defaultIOWIOPS: opts.DefaultIOWIOPS,
		watchers:       make(map[string]*oomWatcher),
	}, nil
}

// RelativePath returns the OCI linux.cgroupsPath value for sandboxID (e.g. "/strata.slice/<id>.scope").
func (m *Manager) RelativePath(sandboxID string) string {
	return "/" + m.slice + "/" + sandboxID + ".scope"
}

// ScopePath returns the validated host filesystem path for sandboxID's scope directory.
func (m *Manager) ScopePath(sandboxID string) (string, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return "", err
	}
	return strings.TrimRight(m.rootDir, "/") + m.RelativePath(sandboxID), nil
}

// Prepare ensures the slice and <id>.scope exist, enables required controllers, and applies limits.
func (m *Manager) Prepare(ctx context.Context, sandboxID string, limits sandbox.Limits) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err := enableSliceControllers(m.rootDir, m.slice); err != nil {
		return err
	}
	scope := scopeDirName(sandboxID)
	dirFD, err := openTargetDirFD(m.rootDir, m.slice, scope, true)
	if err != nil {
		return fmt.Errorf("create cgroup scope %s: %w", sandboxID, err)
	}
	// Close FD via helper in platform layer by writing via ApplyLimits.
	_ = closeRawFD(dirFD)

	if err := m.ApplyLimits(ctx, sandboxID, limits); err != nil {
		_ = removeScopeAndProcesses(context.WithoutCancel(ctx), m.rootDir, m.slice, scope)
		return err
	}
	return nil
}

// ApplyLimits writes cgroup v2 resource controls to an existing sandbox scope.
// It resets cpu.max.burst to 0 before updating cpu.max so downward CPU scaling cannot hit EINVAL.
func (m *Manager) ApplyLimits(ctx context.Context, sandboxID string, limits sandbox.Limits) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	scope := scopeDirName(sandboxID)
	exists, err := pathExistsInSubdir(m.rootDir, m.slice, scope)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: %s", ErrNotFound, sandboxID)
	}

	memSpec := ComputeMemorySpec(limits.MemoryMB)
	if limits.MemoryMB > 0 {
		if err := writeFileInSubdir(m.rootDir, m.slice, scope, "memory.max", []byte(strconv.FormatInt(memSpec.MaxBytes, 10)), false); err != nil {
			return fmt.Errorf("set memory.max for %s: %w", sandboxID, err)
		}
		if err := writeFileInSubdir(m.rootDir, m.slice, scope, "memory.high", []byte(strconv.FormatInt(memSpec.HighBytes, 10)), false); err != nil {
			return fmt.Errorf("set memory.high for %s: %w", sandboxID, err)
		}
	}
	if err := writeFileInSubdir(m.rootDir, m.slice, scope, "memory.swap.max", []byte("0"), true); err != nil {
		return fmt.Errorf("set memory.swap.max for %s: %w", sandboxID, err)
	}
	if err := writeFileInSubdir(m.rootDir, m.slice, scope, "memory.oom.group", []byte("1"), true); err != nil {
		return fmt.Errorf("set memory.oom.group for %s: %w", sandboxID, err)
	}

	if limits.CPUMillis > 0 {
		cpuSpec := ComputeCPUSpec(limits.CPUMillis, limits.CPUBurstMillis)
		// Clear burst before possibly reducing quota, because kernel rejects burst > quota with EINVAL.
		_ = writeFileInSubdir(m.rootDir, m.slice, scope, "cpu.max.burst", []byte("0"), true)
		cpuMaxVal := fmt.Sprintf("%d %d", cpuSpec.QuotaUS, cpuSpec.PeriodUS)
		if err := writeFileInSubdir(m.rootDir, m.slice, scope, "cpu.max", []byte(cpuMaxVal), false); err != nil {
			return fmt.Errorf("set cpu.max for %s: %w", sandboxID, err)
		}
		if err := writeFileInSubdir(m.rootDir, m.slice, scope, "cpu.max.burst", []byte(strconv.FormatInt(cpuSpec.BurstUS, 10)), true); err != nil {
			return fmt.Errorf("set cpu.max.burst for %s: %w", sandboxID, err)
		}
		if err := writeFileInSubdir(m.rootDir, m.slice, scope, "cpu.weight", []byte(strconv.FormatInt(cpuSpec.Weight, 10)), true); err != nil {
			return fmt.Errorf("set cpu.weight for %s: %w", sandboxID, err)
		}
	}

	if limits.PIDs > 0 {
		if err := writeFileInSubdir(m.rootDir, m.slice, scope, "pids.max", []byte(strconv.FormatInt(limits.PIDs, 10)), false); err != nil {
			return fmt.Errorf("set pids.max for %s: %w", sandboxID, err)
		}
	}

	m.applyBestEffortIOMax(sandboxID, scope)
	return nil
}

func (m *Manager) applyBestEffortIOMax(sandboxID, scope string) {
	if m.defaultIORBPS <= 0 && m.defaultIOWBPS <= 0 && m.defaultIORIOPS <= 0 && m.defaultIOWIOPS <= 0 {
		return
	}
	majMin := m.resolveBlockDev()
	if majMin == "" {
		return
	}
	parts := []string{majMin}
	if m.defaultIORBPS > 0 {
		parts = append(parts, "rbps="+strconv.FormatInt(m.defaultIORBPS, 10))
	}
	if m.defaultIOWBPS > 0 {
		parts = append(parts, "wbps="+strconv.FormatInt(m.defaultIOWBPS, 10))
	}
	if m.defaultIORIOPS > 0 {
		parts = append(parts, "riops="+strconv.FormatInt(m.defaultIORIOPS, 10))
	}
	if m.defaultIOWIOPS > 0 {
		parts = append(parts, "wiops="+strconv.FormatInt(m.defaultIOWIOPS, 10))
	}
	line := strings.Join(parts, " ")
	if err := writeFileInSubdir(m.rootDir, m.slice, scope, "io.max", []byte(line), true); err != nil {
		m.logger.Debug("best-effort io.max ignored by kernel",
			slog.String("sandbox_id", sandboxID),
			slog.String("io_max", line),
			slog.String("error", err.Error()),
		)
	}
}

func (m *Manager) resolveBlockDev() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.blockDevLookedUp {
		return m.blockDevMajorMin
	}
	m.blockDevLookedUp = true
	if m.dataDir == "" {
		return ""
	}
	if dev, err := discoverBlockDevice(m.dataDir); err == nil {
		m.blockDevMajorMin = dev
	}
	return m.blockDevMajorMin
}

// Freeze freezes all processes inside sandboxID's cgroup v2 scope and waits until frozen=1.
func (m *Manager) Freeze(ctx context.Context, sandboxID string) error {
	return m.setFreezeState(ctx, sandboxID, true)
}

// Thaw resumes all processes inside sandboxID's cgroup v2 scope and waits until frozen=0.
func (m *Manager) Thaw(ctx context.Context, sandboxID string) error {
	return m.setFreezeState(ctx, sandboxID, false)
}

// IsFrozen reports whether sandboxID's cgroup v2 scope currently has frozen=1.
func (m *Manager) IsFrozen(ctx context.Context, sandboxID string) (bool, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return false, err
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	raw, err := readFileInSubdir(m.rootDir, m.slice, scopeDirName(sandboxID), "cgroup.events")
	if err != nil {
		if isNotExistErr(err) {
			return false, fmt.Errorf("%w: %s", ErrNotFound, sandboxID)
		}
		return false, err
	}
	return ParseFreezeState(string(raw))
}

func (m *Manager) setFreezeState(ctx context.Context, sandboxID string, freeze bool) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	scope := scopeDirName(sandboxID)
	val := "0"
	if freeze {
		val = "1"
	}
	if err := writeFileInSubdir(m.rootDir, m.slice, scope, "cgroup.freeze", []byte(val), false); err != nil {
		if isNotExistErr(err) {
			return fmt.Errorf("%w: %s", ErrNotFound, sandboxID)
		}
		return fmt.Errorf("write cgroup.freeze=%s for %s: %w", val, sandboxID, err)
	}

	deadline := time.Now().Add(2 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	for {
		frozen, err := m.IsFrozen(ctx, sandboxID)
		if err == nil && frozen == freeze {
			return nil
		}
		if err != nil && errors.Is(err, ErrNotFound) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: timed out waiting for frozen=%v on %s", ErrTimeout, freeze, sandboxID)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// WatchOOM begins watching <scope>/memory.events for sandboxID using Linux inotify and publishes
// events.EventSandboxOOM whenever oom_kill or oom_group_kill increases.
// Safe to call idempotently if already watching sandboxID.
func (m *Manager) WatchOOM(ownerID, sandboxID string) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	scope := scopeDirName(sandboxID)
	initialRaw, err := readFileInSubdir(m.rootDir, m.slice, scope, "memory.events")
	if err != nil {
		if isNotExistErr(err) {
			return fmt.Errorf("%w: %s", ErrNotFound, sandboxID)
		}
		return fmt.Errorf("read initial memory.events for %s: %w", sandboxID, err)
	}
	prev := ParseMemoryEvents(string(initialRaw))
	maxRaw, _ := readFileInSubdir(m.rootDir, m.slice, scope, "memory.max")
	memMaxStr := strings.TrimSpace(string(maxRaw))

	m.mu.Lock()
	if old, exists := m.watchers[sandboxID]; exists {
		delete(m.watchers, sandboxID)
		m.mu.Unlock()
		old.cancel()
		old.handle.stop()
	} else {
		m.mu.Unlock()
	}

	watchCtx, cancel := context.WithCancel(context.Background())
	var stateMu sync.Mutex

	handle, err := startMemoryEventsWatcher(watchCtx, m.rootDir, m.slice, scope, func(cur MemoryEvents, readErr error) {
		if readErr != nil {
			return
		}
		stateMu.Lock()
		deltaKill := uint64(0)
		if cur.OOMKill > prev.OOMKill {
			deltaKill = cur.OOMKill - prev.OOMKill
		}
		deltaGroupKill := uint64(0)
		if cur.OOMGroupKill > prev.OOMGroupKill {
			deltaGroupKill = cur.OOMGroupKill - prev.OOMGroupKill
		}
		if deltaKill == 0 && deltaGroupKill == 0 {
			prev = cur
			stateMu.Unlock()
			return
		}
		prev = cur
		stateMu.Unlock()

		m.logger.Warn("sandbox OOM kill detected",
			slog.String("sandbox_id", sandboxID),
			slog.String("owner_id", ownerID),
			slog.Uint64("oom_kill", cur.OOMKill),
			slog.Uint64("oom_group_kill", cur.OOMGroupKill),
			slog.String("memory_max", memMaxStr),
		)

		var memLimit int64
		if v, pErr := strconv.ParseInt(strings.TrimSpace(memMaxStr), 10, 64); pErr == nil && v > 0 {
			memLimit = v
		}
		var oomCount, oomKillCount int64
		if cur.OOM > (1<<63 - 1) {
			oomCount = 1<<63 - 1
		} else {
			oomCount = int64(cur.OOM)
		}
		if cur.OOMKill > (1<<63 - 1) {
			oomKillCount = 1<<63 - 1
		} else {
			oomKillCount = int64(cur.OOMKill)
		}
		diag := OOMDiagnostic{
			SandboxID:     sandboxID,
			OwnerID:       ownerID,
			OOMCount:      oomCount,
			OOMKillCount:  oomKillCount,
			MemLimitBytes: memLimit,
			ScopeKilled:   deltaGroupKill > 0,
			ActionTaken:   OOMPolicyNone,
			OccurredAt:    time.Now().UTC(),
		}
		m.mu.Lock()
		hist := m.oomHistory
		cb := m.oomCallback
		m.mu.Unlock()
		if hist != nil {
			rCtx, rCancel := context.WithTimeout(context.Background(), 2*time.Second)
			if rErr := hist.Record(rCtx, diag); rErr != nil {
				m.logger.Warn("failed to persist OOM diagnostic", slog.String("sandbox_id", sandboxID), slog.String("error", rErr.Error()))
			}
			rCancel()
		}
		if cb != nil {
			go func(d OOMDiagnostic) {
				defer func() {
					if rec := recover(); rec != nil {
						m.logger.Error("OOM callback recovered panic", slog.Any("panic", rec))
					}
				}()
				cb(d)
			}(diag)
		}

		if m.bus != nil {
			payload, _ := json.Marshal(map[string]any{
				"oom":                  cur.OOM,
				"oom_kill":             cur.OOMKill,
				"oom_group_kill":       cur.OOMGroupKill,
				"delta_oom_kill":       deltaKill,
				"delta_oom_group_kill": deltaGroupKill,
				"memory_max":           memMaxStr,
			})
			pubCtx, pubCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = m.bus.Publish(pubCtx, events.Event{
				Type:      events.EventSandboxOOM,
				OwnerID:   ownerID,
				SandboxID: sandboxID,
				Payload:   payload,
			})
			pubCancel()
		}
	})
	if err != nil {
		cancel()
		return err
	}

	m.mu.Lock()
	m.watchers[sandboxID] = &oomWatcher{cancel: cancel, handle: handle}
	m.mu.Unlock()
	return nil
}

// SetOOMHistory configures bounded SQLite persistence for OOM diagnostic events.
func (m *Manager) SetOOMHistory(h *OOMHistoryStore) {
	m.mu.Lock()
	m.oomHistory = h
	m.mu.Unlock()
}

// SetOOMCallback registers an optional callback invoked asynchronously on OOM kill events.
func (m *Manager) SetOOMCallback(fn func(OOMDiagnostic)) {
	m.mu.Lock()
	m.oomCallback = fn
	m.mu.Unlock()
}

// UnwatchOOM stops the active OOM watcher for sandboxID if present.
func (m *Manager) UnwatchOOM(sandboxID string) {
	m.mu.Lock()
	w, ok := m.watchers[sandboxID]
	if ok {
		delete(m.watchers, sandboxID)
	}
	m.mu.Unlock()
	if ok {
		w.cancel()
		w.handle.stop()
	}
}

// Destroy stops OOM watching, thaws/kills any remaining processes in sandboxID's scope, removes the scope,
// and removes the parent slice directory if now empty so leak detectors see zero leftover cgroups.
func (m *Manager) Destroy(ctx context.Context, sandboxID string) error {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return err
	}
	m.UnwatchOOM(sandboxID)
	if err := removeScopeAndProcesses(ctx, m.rootDir, m.slice, scopeDirName(sandboxID)); err != nil {
		return err
	}
	// Remove slice directory if empty (no-op when other scopes remain).
	_ = removeDirIfEmpty(m.rootDir, m.slice)
	return nil
}

// ListScopes returns active sandbox IDs that currently have a <id>.scope directory under the slice.
func (m *Manager) ListScopes(_ context.Context) ([]string, error) {
	return listScopesInSlice(m.rootDir, m.slice)
}

// ProtectDaemon moves the current daemon process into <daemonSlice> with memory.min protection (§9.5).
func (m *Manager) ProtectDaemon(memoryMinBytes int64) error {
	orig, err := moveCurrentProcessToSubdir(m.rootDir, m.daemonSlice, memoryMinBytes)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.daemonProtected = true
	if m.origDaemonCgroup == "" {
		m.origDaemonCgroup = orig
	}
	m.mu.Unlock()
	return nil
}

// Close stops all active OOM watchers, removes an empty parent slice, and restores the daemon cgroup if protected.
func (m *Manager) Close() error {
	m.mu.Lock()
	watchers := make([]*oomWatcher, 0, len(m.watchers))
	for id, w := range m.watchers {
		watchers = append(watchers, w)
		delete(m.watchers, id)
	}
	daemonProtected := m.daemonProtected
	origCgroup := m.origDaemonCgroup
	m.daemonProtected = false
	m.mu.Unlock()

	for _, w := range watchers {
		w.cancel()
		w.handle.stop()
	}
	var errs []error
	if err := removeDirIfEmpty(m.rootDir, m.slice); err != nil && !isNotExistErr(err) {
		errs = append(errs, err)
	}
	if daemonProtected {
		if err := restoreProcessCgroup(m.rootDir, origCgroup); err != nil {
			errs = append(errs, err)
		}
		_ = removeDirIfEmpty(m.rootDir, m.daemonSlice)
	}
	return errors.Join(errs...)
}

func scopeDirName(sandboxID string) string {
	return sandboxID + ".scope"
}

func closeRawFD(fd int) error {
	return closeFDImpl(fd)
}
