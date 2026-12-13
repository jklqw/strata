package ports

import (
	"context"
	"sync"
	"time"
)

// tokenBucket implements bounded-burst throughput rate limiting with TCP backpressure.
type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	nowFn  func() time.Time
}

func newTokenBucket(rate, burst float64, nowFn func() time.Time) *tokenBucket {
	if nowFn == nil {
		nowFn = time.Now
	}
	if rate <= 0 {
		return nil
	}
	if burst < 1 {
		burst = rate
	}
	return &tokenBucket{
		rate:   rate,
		burst:  burst,
		tokens: burst,
		last:   nowFn(),
		nowFn:  nowFn,
	}
}

func (b *tokenBucket) refillLocked(now time.Time) {
	if now.After(b.last) {
		elapsed := now.Sub(b.last).Seconds()
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
}

// Wait blocks until n tokens are available or ctx cancels.
func (b *tokenBucket) Wait(ctx context.Context, n float64) error {
	if b == nil || n <= 0 {
		return nil
	}
	rem := n
	for rem > 0 {
		step := rem
		if step > b.burst {
			step = b.burst
		}
		b.mu.Lock()
		b.refillLocked(b.nowFn())
		if b.tokens >= step {
			b.tokens -= step
			rem -= step
			b.mu.Unlock()
			continue
		}
		deficit := step - b.tokens
		waitDur := time.Duration((deficit / b.rate) * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		b.mu.Unlock()

		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}
