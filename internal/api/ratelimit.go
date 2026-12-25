package api

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	defaultReadRPS      = 120.0
	defaultReadBurst    = 240
	defaultMutateRPS    = 20.0
	defaultMutateBurst  = 40
	maxRateLimitClients = 4096
	bucketIdleTTL       = 10 * time.Minute
)

type tokenBucket struct {
	tokens   float64
	lastRef  time.Time
	lastSeen time.Time
}

// RateLimiter enforces bounded per-client token-bucket limits separated into
// read vs mutating/expensive HTTP request budgets (§13.2(1)).
type RateLimiter struct {
	readRPS     float64
	readBurst   float64
	mutateRPS   float64
	mutateBurst float64
	maxClients  int
	nowFn       func() time.Time

	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

// RateLimiterOptions configures a RateLimiter.
type RateLimiterOptions struct {
	ReadRPS     float64
	ReadBurst   int
	MutateRPS   float64
	MutateBurst int
	MaxClients  int
	Now         func() time.Time
}

// NewRateLimiter constructs a bounded token-bucket RateLimiter with safe defaults.
func NewRateLimiter(opts RateLimiterOptions) *RateLimiter {
	readRPS := opts.ReadRPS
	if readRPS <= 0 {
		readRPS = defaultReadRPS
	}
	readBurst := opts.ReadBurst
	if readBurst <= 0 {
		readBurst = defaultReadBurst
	}
	mutateRPS := opts.MutateRPS
	if mutateRPS <= 0 {
		mutateRPS = defaultMutateRPS
	}
	mutateBurst := opts.MutateBurst
	if mutateBurst <= 0 {
		mutateBurst = defaultMutateBurst
	}
	maxClients := opts.MaxClients
	if maxClients <= 0 {
		maxClients = maxRateLimitClients
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &RateLimiter{
		readRPS:     readRPS,
		readBurst:   float64(readBurst),
		mutateRPS:   mutateRPS,
		mutateBurst: float64(mutateBurst),
		maxClients:  maxClients,
		nowFn:       nowFn,
		buckets:     make(map[string]*tokenBucket),
	}
}

// Allow consumes one token for actorKey under the read or mutate budget.
// Returns (allowed, retryAfterSeconds).
func (rl *RateLimiter) Allow(actorKey string, mutate bool) (bool, int) {
	rps, burst := rl.readRPS, rl.readBurst
	class := "r:"
	if mutate {
		rps, burst = rl.mutateRPS, rl.mutateBurst
		class = "m:"
	}
	key := class + actorKey
	now := rl.nowFn()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, ok := rl.buckets[key]
	if !ok {
		if len(rl.buckets) >= rl.maxClients {
			rl.evictLocked(now)
		}
		b = &tokenBucket{
			tokens:   burst,
			lastRef:  now,
			lastSeen: now,
		}
		rl.buckets[key] = b
	}

	elapsed := now.Sub(b.lastRef).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(burst, b.tokens+elapsed*rps)
		b.lastRef = now
	}
	b.lastSeen = now

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}
	need := 1.0 - b.tokens
	waitS := int(math.Ceil(need / rps))
	if waitS < 1 {
		waitS = 1
	}
	return false, waitS
}

func (rl *RateLimiter) evictLocked(now time.Time) {
	for k, b := range rl.buckets {
		if now.Sub(b.lastSeen) > bucketIdleTTL {
			delete(rl.buckets, k)
		}
	}
	if len(rl.buckets) < rl.maxClients {
		return
	}
	// Still full: evict the oldest seen entry to stay strictly bounded.
	var oldestKey string
	var oldestTime time.Time
	for k, b := range rl.buckets {
		if oldestKey == "" || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
		}
	}
	if oldestKey != "" {
		delete(rl.buckets, oldestKey)
	}
}

// Middleware enforces per-client read/mutate limits while exempting /healthz and /readyz.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			next.ServeHTTP(w, r)
			return
		}
		actor := ActorKey(r)
		mutate := isMutatingMethod(r.Method)
		if allowed, retryAfter := rl.Allow(actor, mutate); !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			WriteError(w, r, http.StatusTooManyRequests, "rate_limited", "request rate limit exceeded", map[string]any{
				"retry_after": retryAfter,
				"bucket":      map[bool]string{true: "mutate", false: "read"}[mutate],
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ActorKey returns a bounded, secret-free identifier for rate limiting and audit logging.
func ActorKey(r *http.Request) string {
	id, ok := VerifiedIdentity(r.Context())
	if !ok || id == nil {
		return "unknown"
	}
	switch id.Transport {
	case "unix":
		if id.HasUnixID {
			return "unix:uid=" + strconv.FormatUint(uint64(id.UID), 10)
		}
		return "unix:unknown"
	case "mtls":
		if id.Subject != "" {
			return "mtls:" + id.Subject
		}
		return "mtls:unknown"
	case "tcp-tls":
		if id.Subject == "bearer" || id.Subject == "" {
			return "tcp-tls:bearer"
		}
		return "tcp-tls:" + id.Subject
	case "bearer":
		// Hash any subject derived from bearer auth so raw secrets never enter logs/maps.
		sum := sha256.Sum256([]byte(id.Subject))
		return "bearer:" + hex.EncodeToString(sum[:6])
	default:
		if id.Subject != "" {
			return id.Transport + ":" + id.Subject
		}
		return id.Transport
	}
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}
