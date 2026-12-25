package stats

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/sandbox"
)

type sampleRing struct {
	buf  []Sample
	head int
	size int
}

func newSampleRing(cap int) *sampleRing {
	if cap <= 0 {
		cap = DefaultRingCapacity
	}
	return &sampleRing{buf: make([]Sample, cap)}
}

func (r *sampleRing) push(s Sample) {
	if len(r.buf) == 0 {
		return
	}
	if r.size < len(r.buf) {
		r.buf[(r.head+r.size)%len(r.buf)] = s
		r.size++
		return
	}
	r.buf[r.head] = s
	r.head = (r.head + 1) % len(r.buf)
}

func (r *sampleRing) latest() (Sample, bool) {
	if r.size == 0 {
		return Sample{}, false
	}
	idx := (r.head + r.size - 1) % len(r.buf)
	return r.buf[idx], true
}

func (r *sampleRing) history(limit int) []Sample {
	if r.size == 0 {
		return nil
	}
	n := r.size
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]Sample, n)
	start := r.size - n
	for i := 0; i < n; i++ {
		out[i] = r.buf[(r.head+start+i)%len(r.buf)]
	}
	return out
}

type prevCounters struct {
	ts           time.Time
	cpuUsageUsec int64
	ioReadBytes  int64
	ioWriteBytes int64
	netRxBytes   int64
	netTxBytes   int64
}

type diskCacheEntry struct {
	fetchedAt time.Time
	home      int64
	system    int64
	limit     int64
}

type subscriber struct {
	sandboxID string
	ch        chan Sample
}

// Collector samples running/paused sandboxes on a fixed interval into bounded per-sandbox rings
// and fans samples out to non-blocking subscribers.
type Collector struct {
	sandboxes    SandboxSource
	cgroups      CgroupReader
	net          NetReader
	disk         DiskReader
	interval     time.Duration
	ringCap      int
	diskCacheTTL time.Duration
	nowFn        func() time.Time
	logger       *slog.Logger

	mu        sync.RWMutex
	rings     map[string]*sampleRing
	prev      map[string]prevCounters
	diskCache map[string]diskCacheEntry
	subs      map[*subscriber]struct{}

	lifeMu   sync.Mutex
	closed   bool
	closedCh chan struct{}
	wg       sync.WaitGroup
}

// NewCollector constructs a stats Collector.
func NewCollector(opts Options) *Collector {
	interval := opts.Interval
	if interval <= 0 {
		interval = DefaultInterval
	}
	ringCap := opts.RingCapacity
	if ringCap <= 0 {
		ringCap = DefaultRingCapacity
	}
	diskTTL := opts.DiskCacheTTL
	if diskTTL <= 0 {
		diskTTL = DefaultDiskCacheTTL
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Collector{
		sandboxes:    opts.Sandboxes,
		cgroups:      opts.Cgroups,
		net:          opts.Net,
		disk:         opts.Disk,
		interval:     interval,
		ringCap:      ringCap,
		diskCacheTTL: diskTTL,
		nowFn:        nowFn,
		logger:       slog.Default(),
		rings:        make(map[string]*sampleRing),
		prev:         make(map[string]prevCounters),
		diskCache:    make(map[string]diskCacheEntry),
		subs:         make(map[*subscriber]struct{}),
		closedCh:     make(chan struct{}),
	}
}

// Start launches the periodic collection loop until ctx is canceled or Close is called.
func (c *Collector) Start(ctx context.Context) {
	c.lifeMu.Lock()
	if c.closed {
		c.lifeMu.Unlock()
		return
	}
	c.wg.Add(1)
	c.lifeMu.Unlock()

	go func() {
		defer c.wg.Done()
		defer func() {
			if rec := recover(); rec != nil {
				c.logger.Error("stats collector loop recovered panic", slog.Any("panic", rec))
			}
		}()
		c.CollectOnce(ctx)
		ticker := time.NewTicker(c.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.closedCh:
				return
			case <-ticker.C:
				c.safeCollectOnce(ctx)
			}
		}
	}()
}

// Close stops the background loop and closes all subscriber channels safely.
func (c *Collector) Close() {
	c.lifeMu.Lock()
	if !c.closed {
		c.closed = true
		close(c.closedCh)
	}
	c.lifeMu.Unlock()
	c.wg.Wait()

	c.mu.Lock()
	for sub := range c.subs {
		delete(c.subs, sub)
		close(sub.ch)
	}
	c.mu.Unlock()
}

func clampUint64(v uint64) int64 {
	const maxInt64 = 1<<63 - 1
	if v > maxInt64 {
		return maxInt64
	}
	return int64(v)
}

func (c *Collector) safeCollectOnce(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			c.logger.Error("stats collect tick recovered panic", slog.Any("panic", rec))
		}
	}()
	c.CollectOnce(ctx)
}

// CollectOnce performs one non-blocking sampling sweep across running/paused sandboxes.
func (c *Collector) CollectOnce(ctx context.Context) {
	if c.sandboxes == nil {
		return
	}
	list, err := c.sandboxes.List(ctx, sandbox.ListFilter{})
	if err != nil {
		return
	}
	now := c.nowFn()
	active := make(map[string]struct{}, len(list))
	collected := make([]Sample, 0, len(list))

	for _, sb := range list {
		if sb == nil {
			continue
		}
		if sb.State != sandbox.StateRunning && sb.State != sandbox.StatePaused {
			continue
		}
		active[sb.ID] = struct{}{}
		s, ok := c.sampleOne(ctx, sb, now)
		if ok {
			collected = append(collected, s)
		}
	}

	c.mu.Lock()
	// Prune previous counters for sandboxes that are no longer running/paused so restart resets cleanly.
	for id := range c.prev {
		if _, ok := active[id]; !ok {
			delete(c.prev, id)
		}
	}
	for _, s := range collected {
		ring := c.rings[s.SandboxID]
		if ring == nil {
			ring = newSampleRing(c.ringCap)
			c.rings[s.SandboxID] = ring
		}
		ring.push(s)
		// Fan out to subscribers non-blockingly under registry mutex so owner alone closes channels.
		for sub := range c.subs {
			if sub.sandboxID != "" && sub.sandboxID != s.SandboxID {
				continue
			}
			select {
			case sub.ch <- s:
			default:
				// Slow consumer: drop sample rather than blocking collector.
			}
		}
	}
	c.mu.Unlock()
}

func (c *Collector) sampleOne(ctx context.Context, sb *sandbox.Sandbox, now time.Time) (Sample, bool) {
	s := Sample{
		Timestamp:     now,
		SandboxID:     sb.ID,
		OwnerID:       sb.OwnerID,
		State:         string(sb.State),
		MemLimitBytes: sb.Limits.MemoryMB * 1024 * 1024,
	}
	if !sb.UpdatedAt.IsZero() && now.After(sb.UpdatedAt) {
		s.UptimeS = int64(now.Sub(sb.UpdatedAt).Seconds())
	}

	if c.cgroups != nil {
		cg, err := c.cgroups.Read(sb.ID)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return Sample{}, false
			}
		} else {
			s.MemCurrentBytes = cg.MemCurrentBytes
			s.MemPeakBytes = cg.MemPeakBytes
			if cg.MemLimitBytes > 0 {
				s.MemLimitBytes = cg.MemLimitBytes
			}
			s.MemHighEvents = cg.MemHighEvents
			s.CPUUsageUsec = cg.CPUUsageUsec
			s.CPUThrottledUsec = cg.CPUThrottledUsec
			s.IOReadBytes = cg.IOReadBytes
			s.IOWriteBytes = cg.IOWriteBytes
			s.PIDsCurrent = cg.PIDsCurrent
		}
	}

	if c.net != nil {
		if nc, err := c.net.Read(sb.ID); err == nil {
			s.NetRxBytes = nc.RxBytes
			s.NetTxBytes = nc.TxBytes
		}
	}

	// Disk usage cached with TTL so expensive scans never run every tick.
	if c.disk != nil {
		c.mu.RLock()
		entry, ok := c.diskCache[sb.ID]
		c.mu.RUnlock()
		if !ok || now.Sub(entry.fetchedAt) >= c.diskCacheTTL {
			if u, err := c.disk.Usage(ctx, sb.ID); err == nil && u != nil {
				entry = diskCacheEntry{
					fetchedAt: now,
					home:      clampUint64(u.HomeBytes),
					system:    clampUint64(u.SystemDiffBytes),
					limit:     clampUint64(u.LimitBytes),
				}
				c.mu.Lock()
				c.diskCache[sb.ID] = entry
				c.mu.Unlock()
			}
		}
		s.DiskHomeBytes = entry.home
		s.DiskSystemBytes = entry.system
		s.DiskLimitBytes = entry.limit
	}

	// Compute rates against previous sample, handling counter resets cleanly.
	c.mu.Lock()
	if prev, ok := c.prev[sb.ID]; ok {
		dt := now.Sub(prev.ts).Seconds()
		if dt > 0 {
			if s.CPUUsageUsec >= prev.cpuUsageUsec {
				cpuCores := float64(sb.Limits.CPUMillis) / 1000.0
				if cpuCores <= 0 {
					cpuCores = 1
				}
				dCPU := float64(s.CPUUsageUsec-prev.cpuUsageUsec) / 1e6
				s.CPUPercent = (dCPU / (dt * cpuCores)) * 100.0
			}
			if s.IOReadBytes >= prev.ioReadBytes {
				s.IOReadBPS = float64(s.IOReadBytes-prev.ioReadBytes) / dt
			}
			if s.IOWriteBytes >= prev.ioWriteBytes {
				s.IOWriteBPS = float64(s.IOWriteBytes-prev.ioWriteBytes) / dt
			}
			if s.NetRxBytes >= prev.netRxBytes {
				s.NetRxBPS = float64(s.NetRxBytes-prev.netRxBytes) / dt
			}
			if s.NetTxBytes >= prev.netTxBytes {
				s.NetTxBPS = float64(s.NetTxBytes-prev.netTxBytes) / dt
			}
		}
	}
	c.prev[sb.ID] = prevCounters{
		ts:           now,
		cpuUsageUsec: s.CPUUsageUsec,
		ioReadBytes:  s.IOReadBytes,
		ioWriteBytes: s.IOWriteBytes,
		netRxBytes:   s.NetRxBytes,
		netTxBytes:   s.NetTxBytes,
	}
	c.mu.Unlock()

	return s, true
}

// Latest returns the most recent sample for sandboxID.
func (c *Collector) Latest(sandboxID string) (Sample, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r := c.rings[sandboxID]
	if r == nil {
		return Sample{}, false
	}
	return r.latest()
}

// History returns up to limit samples (oldest to newest; limit <= 0 returns full ring).
func (c *Collector) History(sandboxID string, limit int) []Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	r := c.rings[sandboxID]
	if r == nil {
		return nil
	}
	return r.history(limit)
}

// Remove drops cached samples, counters, and disk cache for a deleted/evicted sandbox
// so ring memory and Prometheus series cardinality remain strictly bounded.
func (c *Collector) Remove(sandboxID string) {
	c.mu.Lock()
	delete(c.rings, sandboxID)
	delete(c.prev, sandboxID)
	delete(c.diskCache, sandboxID)
	c.mu.Unlock()
}

// LatestByOwner returns the latest sample for every sandbox belonging to ownerID (or all if empty).
func (c *Collector) LatestByOwner(ownerID string) []Sample {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Sample, 0, len(c.rings))
	for _, r := range c.rings {
		s, ok := r.latest()
		if !ok {
			continue
		}
		if ownerID != "" && s.OwnerID != ownerID {
			continue
		}
		out = append(out, s)
	}
	return out
}

// Subscribe registers a non-blocking subscriber for samples of sandboxID (empty = all).
// Unsubscribe deletes the subscriber and closes its channel under the registry mutex.
func (c *Collector) Subscribe(sandboxID string, bufSize int) (<-chan Sample, func()) {
	if bufSize <= 0 {
		bufSize = 16
	}
	sub := &subscriber{
		sandboxID: sandboxID,
		ch:        make(chan Sample, bufSize),
	}
	c.mu.Lock()
	c.subs[sub] = struct{}{}
	c.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			c.mu.Lock()
			if _, ok := c.subs[sub]; ok {
				delete(c.subs, sub)
				close(sub.ch)
			}
			c.mu.Unlock()
		})
	}
	return sub.ch, unsub
}
