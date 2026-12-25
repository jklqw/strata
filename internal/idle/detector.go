package idle

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/stats"
)

const (
	// DefaultInterval is how often the idle detector scans sandboxes.
	DefaultInterval = 15 * time.Second
	// DefaultIdleCPUPct is the CPU utilization ceiling considered idle (§11.2).
	DefaultIdleCPUPct = 2.0
	// DefaultNetIdleBPS is the network byte-rate ceiling considered idle.
	DefaultNetIdleBPS = 1024.0
	// DefaultMaxParallelCheckpoints bounds concurrent final checkpoints so idling sandboxes never stampede BlobStore.
	DefaultMaxParallelCheckpoints = 2

	// EventIdlePaused is emitted when an idle sandbox is frozen via cgroup.freeze.
	EventIdlePaused = "sandbox.idle_paused"
	// EventIdleStopped is emitted when an idle sandbox stops.
	EventIdleStopped = "idle.stopped"
	// EventIdleEvicted is emitted when an idle sandbox is evicted to cold.
	EventIdleEvicted = "idle.evicted"
	// EventIdleCheckpointFailed is emitted when the final checkpoint fails before stop.
	EventIdleCheckpointFailed = "idle.checkpoint_failed"
	// EventIdleSkipped is emitted when an idle action is skipped with a reason.
	EventIdleSkipped = "idle.skipped"
)

// Action identifies the lifecycle action decided by Evaluate.
type Action int

// Idle evaluation actions.
const (
	ActionNone Action = iota
	ActionFreeze
	ActionStop
	ActionEvict
)

// Decision holds the outcome of evaluating one sandbox's idle policy.
type Decision struct {
	Action Action
	Reason string
	IdleS  int64
}

// Checks reports live exclusion flags for a sandbox.
type Checks struct {
	JobRunning     bool
	HookPending    bool
	SessionActive  bool
	RestoreOrClone bool
}

// Dependencies supplies external services used by Detector.
type Dependencies interface {
	ListSandboxes(ctx context.Context) ([]*sandbox.Sandbox, error)
	ActivityChecks(ctx context.Context, sandboxID string) Checks
	FreezeSandbox(ctx context.Context, sandboxID string) error
	FinalCheckpoint(ctx context.Context, sandboxID string) error
	StopSandbox(ctx context.Context, sandboxID string) error
	EvictSandbox(ctx context.Context, sandboxID string) error
}

// Options configures an idle Detector.
type Options struct {
	Deps                   Dependencies
	Stats                  *stats.Collector
	Bus                    *events.Bus
	Interval               time.Duration
	IdleCPUPct             float64
	NetIdleBPS             float64
	MaxParallelCheckpoints int
	Now                    func() time.Time
}

// Evaluate determines the idle action for one sandbox using pure, testable rules.
func Evaluate(sb *sandbox.Sandbox, sample *stats.Sample, checks Checks, cpuPctThresh, netBPSThresh float64, now time.Time) Decision {
	if sb == nil {
		return Decision{Action: ActionNone, Reason: "nil_sandbox"}
	}
	if sb.State != sandbox.StateRunning && sb.State != sandbox.StateStopped {
		return Decision{Action: ActionNone, Reason: "state_" + string(sb.State)}
	}
	if sb.KeepAlive {
		return Decision{Action: ActionNone, Reason: "keep_alive"}
	}
	if checks.JobRunning {
		return Decision{Action: ActionNone, Reason: "job_running"}
	}
	if checks.HookPending {
		return Decision{Action: ActionNone, Reason: "hook_pending"}
	}
	if checks.SessionActive {
		return Decision{Action: ActionNone, Reason: "session_active"}
	}
	if checks.RestoreOrClone {
		return Decision{Action: ActionNone, Reason: "restore_or_clone_running"}
	}

	lastAct := sb.UpdatedAt
	if sb.LastActivityAt != nil && !sb.LastActivityAt.IsZero() {
		lastAct = *sb.LastActivityAt
	}
	if lastAct.IsZero() {
		return Decision{Action: ActionNone, Reason: "no_activity_timestamp"}
	}
	idleDur := now.Sub(lastAct)
	if idleDur < 0 {
		idleDur = 0
	}
	idleS := int64(idleDur.Seconds())

	if sb.State == sandbox.StateRunning {
		if sample != nil {
			if cpuPctThresh <= 0 {
				cpuPctThresh = DefaultIdleCPUPct
			}
			if sample.CPUPercent > cpuPctThresh {
				return Decision{Action: ActionNone, Reason: "cpu_active", IdleS: idleS}
			}
			if netBPSThresh > 0 && (sample.NetRxBPS+sample.NetTxBPS) > netBPSThresh {
				return Decision{Action: ActionNone, Reason: "net_active", IdleS: idleS}
			}
		}
		if sb.IdlePolicy.StopAfterS > 0 && idleS >= int64(sb.IdlePolicy.StopAfterS) {
			return Decision{Action: ActionStop, Reason: "stop_after_s", IdleS: idleS}
		}
		if sb.IdlePolicy.FreezeAfterS > 0 && idleS >= int64(sb.IdlePolicy.FreezeAfterS) {
			// Hook point for S074 (freeze-on-idle).
			return Decision{Action: ActionFreeze, Reason: "freeze_after_s", IdleS: idleS}
		}
		return Decision{Action: ActionNone, Reason: "not_expired", IdleS: idleS}
	}

	// StateStopped: evaluate eviction deadline.
	if sb.IdlePolicy.EvictAfterS > 0 && idleS >= int64(sb.IdlePolicy.EvictAfterS) {
		return Decision{Action: ActionEvict, Reason: "evict_after_s", IdleS: idleS}
	}
	return Decision{Action: ActionNone, Reason: "not_expired", IdleS: idleS}
}

// Detector periodically evaluates sandboxes and executes per-sandbox idle actions without global locks.
type Detector struct {
	deps         Dependencies
	stats        *stats.Collector
	bus          *events.Bus
	interval     time.Duration
	cpuPctThresh float64
	netBPSThresh float64
	ckptSem      chan struct{}
	nowFn        func() time.Time
	logger       *slog.Logger

	mu             sync.Mutex
	inProgress     map[string]bool
	evictionBlocks map[string]string

	lifeMu   sync.Mutex
	closed   bool
	closedCh chan struct{}
	wg       sync.WaitGroup
}

// NewDetector constructs an idle Detector.
func NewDetector(opts Options) *Detector {
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	cpuPct := opts.IdleCPUPct
	if cpuPct <= 0 {
		cpuPct = DefaultIdleCPUPct
	}
	netBPS := opts.NetIdleBPS
	if netBPS <= 0 {
		netBPS = DefaultNetIdleBPS
	}
	maxPar := opts.MaxParallelCheckpoints
	if maxPar <= 0 {
		maxPar = DefaultMaxParallelCheckpoints
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Detector{
		deps:           opts.Deps,
		stats:          opts.Stats,
		bus:            opts.Bus,
		interval:       interval,
		cpuPctThresh:   cpuPct,
		netBPSThresh:   netBPS,
		ckptSem:        make(chan struct{}, maxPar),
		nowFn:          nowFn,
		logger:         slog.Default(),
		inProgress:     make(map[string]bool),
		evictionBlocks: make(map[string]string),
		closedCh:       make(chan struct{}),
	}
}

// Start launches the periodic idle detection loop.
func (d *Detector) Start(ctx context.Context) {
	d.lifeMu.Lock()
	if d.closed {
		d.lifeMu.Unlock()
		return
	}
	d.wg.Add(1)
	d.lifeMu.Unlock()

	go func() {
		defer d.wg.Done()
		defer func() {
			if rec := recover(); rec != nil {
				d.logger.Error("idle detector loop recovered panic", slog.Any("panic", rec))
			}
		}()
		ticker := time.NewTicker(d.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-d.closedCh:
				return
			case <-ticker.C:
				d.safeSweep(ctx)
			}
		}
	}()
}

// Close stops the idle detector loop cleanly.
func (d *Detector) Close() {
	d.lifeMu.Lock()
	if !d.closed {
		d.closed = true
		close(d.closedCh)
	}
	d.lifeMu.Unlock()
	d.wg.Wait()
}

// IsEvictionBlocked reports whether eviction is blocked for sandboxID due to a failed final checkpoint.
func (d *Detector) IsEvictionBlocked(sandboxID string) (string, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	r, ok := d.evictionBlocks[sandboxID]
	return r, ok
}

// ClearEvictionBlock clears any prior failed-checkpoint eviction block (e.g. after a successful checkpoint).
func (d *Detector) ClearEvictionBlock(sandboxID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.evictionBlocks, sandboxID)
}

func (d *Detector) tryLock(sandboxID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.inProgress[sandboxID] {
		return false
	}
	d.inProgress[sandboxID] = true
	return true
}

func (d *Detector) unlock(sandboxID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.inProgress, sandboxID)
}

func (d *Detector) safeSweep(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			d.logger.Error("idle sweep recovered panic", slog.Any("panic", rec))
		}
	}()
	d.SweepOnce(ctx)
}

// SweepOnce evaluates all sandboxes once using per-sandbox TryLock-style acquisition.
func (d *Detector) SweepOnce(ctx context.Context) {
	if d.deps == nil {
		return
	}
	list, err := d.deps.ListSandboxes(ctx)
	if err != nil {
		return
	}
	now := d.nowFn()
	var wg sync.WaitGroup
	for _, sb := range list {
		if sb == nil || (sb.State != sandbox.StateRunning && sb.State != sandbox.StateStopped) {
			continue
		}
		if !d.tryLock(sb.ID) {
			continue
		}
		var sp *stats.Sample
		if d.stats != nil {
			if s, ok := d.stats.Latest(sb.ID); ok {
				cp := s
				sp = &cp
			}
		}
		checks := d.deps.ActivityChecks(ctx, sb.ID)
		dec := Evaluate(sb, sp, checks, d.cpuPctThresh, d.netBPSThresh, now)
		if dec.Action == ActionNone {
			if dec.Reason != "not_expired" && dec.Reason != "state_stopped" {
				d.emit(ctx, EventIdleSkipped, sb, map[string]any{"reason": dec.Reason, "idle_s": dec.IdleS})
			}
			d.unlock(sb.ID)
			continue
		}

		wg.Add(1)
		go func(target *sandbox.Sandbox, decision Decision) {
			defer wg.Done()
			defer d.unlock(target.ID)
			defer func() {
				if rec := recover(); rec != nil {
					d.logger.Error("idle action recovered panic", slog.String("sandbox_id", target.ID), slog.Any("panic", rec))
				}
			}()
			d.execute(ctx, target, decision)
		}(sb, dec)
	}
	wg.Wait()
}

func (d *Detector) execute(ctx context.Context, sb *sandbox.Sandbox, dec Decision) {
	switch dec.Action {
	case ActionFreeze:
		if err := d.deps.FreezeSandbox(ctx, sb.ID); err != nil {
			d.emit(ctx, EventIdleSkipped, sb, map[string]any{"reason": "freeze_failed", "detail": err.Error()})
			return
		}
		d.emit(ctx, EventIdlePaused, sb, map[string]any{"idle_s": dec.IdleS})

	case ActionStop:
		// Rate-limit parallel final checkpoints.
		select {
		case d.ckptSem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		ckptErr := d.deps.FinalCheckpoint(ctx, sb.ID)
		<-d.ckptSem

		if ckptErr != nil {
			// Record eviction block so later idle sweeps do not evict uncheckpointed data,
			// but STILL stop the sandbox to free RAM/CPU (§S070).
			d.mu.Lock()
			d.evictionBlocks[sb.ID] = ckptErr.Error()
			d.mu.Unlock()
			d.emit(ctx, EventIdleCheckpointFailed, sb, map[string]any{"error": ckptErr.Error(), "idle_s": dec.IdleS})
		} else {
			d.ClearEvictionBlock(sb.ID)
		}

		if err := d.deps.StopSandbox(ctx, sb.ID); err != nil {
			d.logger.Warn("idle stop failed", slog.String("sandbox_id", sb.ID), slog.String("err", err.Error()))
			return
		}
		d.emit(ctx, EventIdleStopped, sb, map[string]any{"idle_s": dec.IdleS, "checkpoint_ok": ckptErr == nil})

	case ActionEvict:
		if reason, blocked := d.IsEvictionBlocked(sb.ID); blocked {
			d.emit(ctx, EventIdleSkipped, sb, map[string]any{"reason": "checkpoint_failed_block", "detail": reason})
			return
		}
		if err := d.deps.EvictSandbox(ctx, sb.ID); err != nil {
			d.emit(ctx, EventIdleSkipped, sb, map[string]any{"reason": "evict_refused", "detail": err.Error()})
			return
		}
		d.emit(ctx, EventIdleEvicted, sb, map[string]any{"idle_s": dec.IdleS})
	}
}

func (d *Detector) emit(ctx context.Context, evType string, sb *sandbox.Sandbox, payload map[string]any) {
	if d.bus == nil {
		return
	}
	b, _ := json.Marshal(payload)
	_, _ = d.bus.Publish(context.WithoutCancel(ctx), events.Event{
		Type:      evType,
		OwnerID:   sb.OwnerID,
		SandboxID: sb.ID,
		Payload:   b,
	})
}
