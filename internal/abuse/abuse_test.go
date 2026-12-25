package abuse

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/stats"
)

func TestAbuseDetectorsCooldownAndAutoThrottle(t *testing.T) {
	now := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
	var throttled atomic.Int32
	var suspectCnt atomic.Int32

	bus := events.NewBus(nil, 64)
	det := NewDetector(Options{
		Config: Config{
			CPUPct:          95.0,
			Window:          60 * time.Second,
			Cooldown:        120 * time.Second,
			ConnRatePerS:    100,
			ScanPorts:       25,
			BlockedPortHits: 10,
			BWSatRatio:      0.9,
			AutoThrottle:    true,
		},
		Bus:       bus,
		OnSuspect: func(_, _, _ string) { suspectCnt.Add(1) },
		Throttle: func(_ context.Context, _, _ string) error {
			throttled.Add(1)
			return nil
		},
		Now: func() time.Time { return now },
	})

	sb := stats.Sample{SandboxID: "sbx_abuse1", OwnerID: "owner-1", CPUPercent: 98.0, NetTxBPS: 1024 * 1024}
	ns := NetworkSignals{EgressCapKBps: 1024}

	// Benign short burst (< window) produces ZERO events.
	if got := det.Observe(context.Background(), sb, ns); len(got) != 0 {
		t.Fatalf("expected no events on initial burst, got %v", got)
	}
	now = now.Add(30 * time.Second)
	if got := det.Observe(context.Background(), sb, ns); len(got) != 0 {
		t.Fatalf("expected no events before window elapses, got %v", got)
	}

	// Crossing window emits both cpu_sustained and bw_saturation and auto-throttles.
	now = now.Add(35 * time.Second)
	got := det.Observe(context.Background(), sb, NetworkSignals{
		NewConnRatePerS: 150,
		DistinctPorts:   40,
		BlockedPortHits: 15,
		EgressCapKBps:   1024,
	})
	if len(got) != 5 {
		t.Fatalf("expected all 5 abuse signals to fire, got %v", got)
	}
	if throttled.Load() != 5 || suspectCnt.Load() != 5 {
		t.Fatalf("expected 5 throttles & 5 callbacks, got throttled=%d suspect=%d", throttled.Load(), suspectCnt.Load())
	}

	// Repeated tick within cooldown is deduplicated.
	now = now.Add(10 * time.Second)
	if got2 := det.Observe(context.Background(), sb, NetworkSignals{NewConnRatePerS: 200}); len(got2) != 0 {
		t.Fatalf("expected cooldown dedup, got %v", got2)
	}

	det.Remove(sb.SandboxID)
}
