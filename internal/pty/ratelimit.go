package pty

import (
	"context"
	"sync"
	"time"
)

// tokenBucket implements a bounded-burst token bucket limiter with injectable clock for deterministic testing.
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

// Wait blocks until n tokens are consumed or ctx cancels. Requests larger than burst are consumed in burst-sized steps.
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

// ringBuffer retains up to capBytes of the most recent PTY output for session reconnect replay.
type ringBuffer struct {
	mu       sync.Mutex
	buf      []byte
	capBytes int
	start    int
	size     int
}

func newRingBuffer(capBytes int) *ringBuffer {
	if capBytes <= 0 {
		return nil
	}
	return &ringBuffer{
		buf:      make([]byte, capBytes),
		capBytes: capBytes,
	}
}

func (r *ringBuffer) Write(p []byte) {
	if r == nil || len(p) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(p) >= r.capBytes {
		copy(r.buf, p[len(p)-r.capBytes:])
		r.start = 0
		r.size = r.capBytes
		return
	}

	for _, b := range p {
		pos := (r.start + r.size) % r.capBytes
		r.buf[pos] = b
		if r.size < r.capBytes {
			r.size++
		} else {
			r.start = (r.start + 1) % r.capBytes
		}
	}
}

func (r *ringBuffer) Bytes() []byte {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.size == 0 {
		return nil
	}
	out := make([]byte, r.size)
	first := r.capBytes - r.start
	if first >= r.size {
		copy(out, r.buf[r.start:r.start+r.size])
		return out
	}
	copy(out, r.buf[r.start:])
	copy(out[first:], r.buf[:r.size-first])
	return out
}
