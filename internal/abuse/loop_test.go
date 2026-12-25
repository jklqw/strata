package abuse

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/jklqw/strata/internal/stats"
)

func TestLoopStartCloseNoGoroutineLeak(t *testing.T) {
	det := NewDetector(Options{})
	col := stats.NewCollector(stats.Options{})
	loop := NewLoop(det, col, nil, 10*time.Millisecond)

	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	loop.Start(ctx)
	time.Sleep(25 * time.Millisecond)
	cancel()
	loop.Close()
	time.Sleep(20 * time.Millisecond)
	if after := runtime.NumGoroutine(); after > before+1 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", before, after)
	}
}
