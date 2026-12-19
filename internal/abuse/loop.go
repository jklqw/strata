package abuse

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/stats"
)

// Loop periodically reads latest stats samples and optional network telemetry,
// feeding them into Detector with panic recovery and clean context shutdown.
type Loop struct {
	det       *Detector
	stats     *stats.Collector
	netSource func(sandboxID string) NetworkSignals
	interval  time.Duration
	logger    *slog.Logger

	mu       sync.Mutex
	closed   bool
	closedCh chan struct{}
	wg       sync.WaitGroup
}

// NewLoop constructs a background abuse evaluation loop.
func NewLoop(det *Detector, col *stats.Collector, netSource func(sandboxID string) NetworkSignals, interval time.Duration) *Loop {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	return &Loop{
		det:       det,
		stats:     col,
		netSource: netSource,
		interval:  interval,
		logger:    slog.Default(),
		closedCh:  make(chan struct{}),
	}
}

// Start launches the periodic abuse check loop.
func (l *Loop) Start(ctx context.Context) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.wg.Add(1)
	l.mu.Unlock()

	go func() {
		defer l.wg.Done()
		defer func() {
			if rec := recover(); rec != nil {
				l.logger.Error("abuse loop recovered panic", slog.Any("panic", rec))
			}
		}()
		ticker := time.NewTicker(l.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-l.closedCh:
				return
			case <-ticker.C:
				l.safeTick(ctx)
			}
		}
	}()
}

func (l *Loop) safeTick(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			l.logger.Error("abuse tick recovered panic", slog.Any("panic", rec))
		}
	}()
	if l.det == nil || l.stats == nil {
		return
	}
	for _, s := range l.stats.LatestByOwner("") {
		var ns NetworkSignals
		if l.netSource != nil {
			ns = l.netSource(s.SandboxID)
		}
		l.det.Observe(ctx, s, ns)
	}
}

// Close stops the background loop cleanly.
func (l *Loop) Close() {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.closedCh)
	}
	l.mu.Unlock()
	l.wg.Wait()
}
