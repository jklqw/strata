//go:build linux

package host

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestProbeCmdTimeoutAndCancellation(t *testing.T) {
	if defaultProbeCmdTimeout < 30*time.Second {
		t.Fatalf("defaultProbeCmdTimeout = %v, want >= 30s", defaultProbeCmdTimeout)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := runCmd(ctx, "sleep", "5")
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) && ctx.Err() != context.DeadlineExceeded {
		t.Fatalf("expected parent context cancellation to abort runCmd, got err=%v ctxErr=%v", err, ctx.Err())
	}
	if elapsed > 2*time.Second {
		t.Fatalf("runCmd did not abort promptly on parent cancellation: elapsed=%v", elapsed)
	}
}
