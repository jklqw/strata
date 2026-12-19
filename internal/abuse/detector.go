package abuse

import (
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/stats"
)

const (
	// EventAbuseSuspect is emitted when any abuse detector crosses its threshold.
	EventAbuseSuspect = "abuse.suspect"

	// SignalCPUSustained indicates sustained CPU near 100%.
	SignalCPUSustained = "cpu_sustained"
	// SignalConnRate indicates high new outbound connection rate.
	SignalConnRate = "conn_rate"
	// SignalPortScan indicates fan-out across many distinct destination ports.
	SignalPortScan = "port_scan"
	// SignalBlockedPortHits indicates repeated blocked egress port hits (e.g. SMTP 25/465/587).
	SignalBlockedPortHits = "blocked_port_hits"
	// SignalBWSaturation indicates outbound bandwidth saturated near egress cap.
	SignalBWSaturation = "bw_saturation"

	// DefaultCPUPct is the sustained CPU abuse threshold.
	DefaultCPUPct = 95.0
	// DefaultWindow is the default sliding detection window.
	DefaultWindow = 5 * time.Minute
	// DefaultCooldown prevents event storms for the same (sandbox, signal).
	DefaultCooldown = 5 * time.Minute
	// DefaultConnRatePerS is the new connection rate threshold.
	DefaultConnRatePerS = 100.0
	// DefaultScanPorts is the distinct destination port fan-out threshold.
	DefaultScanPorts = 25
	// DefaultBlockedPortHits is the repeated blocked-port hit threshold.
	DefaultBlockedPortHits = 10
	// DefaultBWSaturationRatio triggers when tx_bps >= ratio * egress_cap_bps.
	DefaultBWSaturationRatio = 0.90
)

// NetworkSignals supplies optional per-sandbox net/nft telemetry counters.
type NetworkSignals struct {
	NewConnRatePerS float64
	DistinctPorts   int
	BlockedPortHits int64
	EgressCapKBps   int64
}

// Config configures abuse detection thresholds and optional auto-throttle.
type Config struct {
	CPUPct          float64
	Window          time.Duration
	Cooldown        time.Duration
	ConnRatePerS    float64
	ScanPorts       int
	BlockedPortHits int64
	BWSatRatio      float64
	AutoThrottle    bool
}

// Options configures a Detector.
type Options struct {
	Config    Config
	Bus       *events.Bus
	OnSuspect func(sandboxID, ownerID, signal string)
	Throttle  func(ctx context.Context, sandboxID, signal string) error
	Now       func() time.Time
}

type signalKey struct {
	sandboxID string
	signal    string
}

type windowState struct {
	cpuSince time.Time
	bwSince  time.Time
}

// Detector tracks sliding-window abuse signals per sandbox with cooldown deduplication
// and optional auto-throttle callbacks.
type Detector struct {
	cfg      Config
	bus      *events.Bus
	onSus    func(sandboxID, ownerID, signal string)
	throttle func(ctx context.Context, sandboxID, signal string) error
	nowFn    func() time.Time
	logger   *slog.Logger

	mu       sync.Mutex
	windows  map[string]*windowState
	lastEmit map[signalKey]time.Time
}

// NewDetector constructs an abuse Detector with safe defaults.
func NewDetector(opts Options) *Detector {
	cfg := opts.Config
	if cfg.CPUPct <= 0 {
		cfg.CPUPct = DefaultCPUPct
	}
	if cfg.Window <= 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.Cooldown <= 0 {
		cfg.Cooldown = DefaultCooldown
	}
	if cfg.ConnRatePerS <= 0 {
		cfg.ConnRatePerS = DefaultConnRatePerS
	}
	if cfg.ScanPorts <= 0 {
		cfg.ScanPorts = DefaultScanPorts
	}
	if cfg.BlockedPortHits <= 0 {
		cfg.BlockedPortHits = DefaultBlockedPortHits
	}
	if cfg.BWSatRatio <= 0 || cfg.BWSatRatio > 1.0 {
		cfg.BWSatRatio = DefaultBWSaturationRatio
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Detector{
		cfg:      cfg,
		bus:      opts.Bus,
		onSus:    opts.OnSuspect,
		throttle: opts.Throttle,
		nowFn:    nowFn,
		logger:   slog.Default(),
		windows:  make(map[string]*windowState),
		lastEmit: make(map[signalKey]time.Time),
	}
}

// Remove clears tracked state for a stopped/deleted sandbox.
func (d *Detector) Remove(sandboxID string) {
	d.mu.Lock()
	delete(d.windows, sandboxID)
	for k := range d.lastEmit {
		if k.sandboxID == sandboxID {
			delete(d.lastEmit, k)
		}
	}
	d.mu.Unlock()
}

// Observe evaluates one sandbox's latest stats and network telemetry against all 5 detectors.
// Returns the list of signals that fired on this observation (after cooldown filtering).
func (d *Detector) Observe(ctx context.Context, s stats.Sample, ns NetworkSignals) []string {
	now := d.nowFn()
	type trigger struct {
		signal    string
		observed  float64
		threshold float64
	}
	var triggers []trigger

	d.mu.Lock()
	ws := d.windows[s.SandboxID]
	if ws == nil {
		ws = &windowState{}
		d.windows[s.SandboxID] = ws
	}

	// 1. Sustained CPU >= cpu_pct over window.
	if s.CPUPercent >= d.cfg.CPUPct {
		if ws.cpuSince.IsZero() {
			ws.cpuSince = now
		} else if now.Sub(ws.cpuSince) >= d.cfg.Window {
			triggers = append(triggers, trigger{SignalCPUSustained, s.CPUPercent, d.cfg.CPUPct})
		}
	} else {
		ws.cpuSince = time.Time{}
	}

	// 2. High new connection rate.
	if ns.NewConnRatePerS >= d.cfg.ConnRatePerS {
		triggers = append(triggers, trigger{SignalConnRate, ns.NewConnRatePerS, d.cfg.ConnRatePerS})
	}

	// 3. Port scan fan-out.
	if ns.DistinctPorts >= d.cfg.ScanPorts {
		triggers = append(triggers, trigger{SignalPortScan, float64(ns.DistinctPorts), float64(d.cfg.ScanPorts)})
	}

	// 4. Repeated blocked-port hits.
	if ns.BlockedPortHits >= d.cfg.BlockedPortHits {
		triggers = append(triggers, trigger{SignalBlockedPortHits, float64(ns.BlockedPortHits), float64(d.cfg.BlockedPortHits)})
	}

	// 5. Outbound bandwidth saturation near egress cap over window.
	if ns.EgressCapKBps > 0 {
		capBPS := float64(ns.EgressCapKBps) * 1024.0 * d.cfg.BWSatRatio
		if s.NetTxBPS >= capBPS {
			if ws.bwSince.IsZero() {
				ws.bwSince = now
			} else if now.Sub(ws.bwSince) >= d.cfg.Window {
				triggers = append(triggers, trigger{SignalBWSaturation, s.NetTxBPS, capBPS})
			}
		} else {
			ws.bwSince = time.Time{}
		}
	}

	var fired []trigger
	for _, tr := range triggers {
		k := signalKey{sandboxID: s.SandboxID, signal: tr.signal}
		if prev, ok := d.lastEmit[k]; ok && now.Sub(prev) < d.cfg.Cooldown {
			continue
		}
		d.lastEmit[k] = now
		fired = append(fired, tr)
	}
	d.mu.Unlock()

	names := make([]string, 0, len(fired))
	for _, tr := range fired {
		throttled := false
		if d.cfg.AutoThrottle && d.throttle != nil {
			if err := d.throttle(ctx, s.SandboxID, tr.signal); err != nil {
				d.logger.Warn("abuse auto-throttle failed", slog.String("sandbox_id", s.SandboxID), slog.String("signal", tr.signal), slog.String("err", err.Error()))
			} else {
				throttled = true
			}
		}
		if d.onSus != nil {
			d.onSus(s.SandboxID, s.OwnerID, tr.signal)
		}
		if d.bus != nil {
			payload, _ := json.Marshal(map[string]any{
				"sandbox_id": s.SandboxID,
				"owner_id":   s.OwnerID,
				"signal":     tr.signal,
				"observed":   tr.observed,
				"threshold":  tr.threshold,
				"window_s":   int64(d.cfg.Window.Seconds()),
				"throttled":  throttled,
			})
			_, _ = d.bus.Publish(context.WithoutCancel(ctx), events.Event{
				Type:      EventAbuseSuspect,
				OwnerID:   s.OwnerID,
				SandboxID: s.SandboxID,
				Payload:   payload,
			})
		}
		names = append(names, tr.signal)
	}
	return names
}
