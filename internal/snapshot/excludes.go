package snapshot

import (
	"context"
	"fmt"
	"path"
	"strings"
	"sync"
	"time"
)

// DefaultSystemExcludes lists §9.2 paths excluded by default from ScopeSystem checkpoints.
var DefaultSystemExcludes = []string{
	"tmp",
	"run",
	"var/cache/apt/archives/*",
	"var/lib/apt/lists/*",
	"root/.cache",
	"var/log/journal",
}

// ValidateExcludePattern verifies that a user-supplied exclude pattern is linear-time
// (no regex/backtracking, no traversal, bounded length) so matching is ReDoS-proof.
func ValidateExcludePattern(pattern string) error {
	clean := strings.TrimPrefix(pattern, "/")
	if clean == "" || len(clean) > 512 {
		return fmt.Errorf("%w: exclude pattern %q length invalid", ErrInvalidConfig, pattern)
	}
	if strings.ContainsRune(clean, 0) || strings.Contains(clean, "..") {
		return fmt.Errorf("%w: invalid exclude pattern %q", ErrInvalidConfig, pattern)
	}
	// Validate syntax with path.Match against a dummy string (linear-time glob).
	if _, err := path.Match(clean, "a"); err != nil {
		return fmt.Errorf("%w: invalid glob %q: %w", ErrInvalidConfig, pattern, err)
	}
	return nil
}

// MatchExclude reports whether relPath (relative, no leading slash) matches any
// exclude pattern via exact path, directory subtree prefix, or linear path.Match glob.
// Non-UTF8 byte paths remain safe because strings compare raw bytes without regex.
func MatchExclude(relPath string, patterns []string) bool {
	for _, raw := range patterns {
		pat := strings.TrimPrefix(raw, "/")
		pat = strings.TrimSuffix(pat, "/")
		if pat == "" {
			continue
		}
		if relPath == pat || strings.HasPrefix(relPath, pat+"/") {
			return true
		}
		if matched, err := path.Match(pat, relPath); err == nil && matched {
			return true
		}
		if strings.HasSuffix(pat, "/*") {
			dir := strings.TrimSuffix(pat, "/*")
			if strings.HasPrefix(relPath, dir+"/") {
				return true
			}
		}
	}
	return false
}

// ioRateLimiter is a simple token bucket throttling disk read throughput during scans.
type ioRateLimiter struct {
	bps    int64
	mu     sync.Mutex
	tokens float64
	burst  float64
	last   time.Time
}

func newIORateLimiter(bps int64) *ioRateLimiter {
	if bps <= 0 {
		return nil
	}
	burst := float64(bps)
	if burst < 1024*1024 {
		burst = 1024 * 1024
	}
	return &ioRateLimiter{
		bps:    bps,
		tokens: burst,
		burst:  burst,
		last:   time.Now(),
	}
}

func (l *ioRateLimiter) Wait(ctx context.Context, n int64) error {
	if l == nil || n <= 0 {
		return nil
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		now := time.Now()
		elapsed := now.Sub(l.last).Seconds()
		if elapsed > 0 {
			l.tokens += elapsed * float64(l.bps)
			if l.tokens > l.burst {
				l.tokens = l.burst
			}
			l.last = now
		}
		need := float64(n)
		if l.tokens >= need || need > l.burst && l.tokens > 0 {
			l.tokens -= need
			l.mu.Unlock()
			return nil
		}
		waitSec := (need - l.tokens) / float64(l.bps)
		l.mu.Unlock()

		waitDur := time.Duration(waitSec * float64(time.Second))
		if waitDur < time.Millisecond {
			waitDur = time.Millisecond
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
