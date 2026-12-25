package stats

import (
	"context"
	"errors"
	"time"

	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/sandbox"
)

const (
	// DefaultInterval is the default per-sandbox sampling period (§12).
	DefaultInterval = 5 * time.Second
	// DefaultRingCapacity keeps the last 15 minutes at 5 s resolution.
	DefaultRingCapacity = 180
	// DefaultDiskCacheTTL caches quota/disk reads so expensive scans never run per tick.
	DefaultDiskCacheTTL = 30 * time.Second
)

// ErrNotFound indicates a cgroup scope or netdev disappeared (e.g. sandbox stopped mid-read).
var ErrNotFound = errors.New("stats: source not found")

// Sample is a single point-in-time resource measurement for one sandbox.
type Sample struct {
	Timestamp        time.Time `json:"timestamp"`
	SandboxID        string    `json:"sandbox_id"`
	OwnerID          string    `json:"owner_id"`
	State            string    `json:"state"`
	UptimeS          int64     `json:"uptime_s"`
	MemCurrentBytes  int64     `json:"mem_current_bytes"`
	MemPeakBytes     int64     `json:"mem_peak_bytes"`
	MemLimitBytes    int64     `json:"mem_limit_bytes"`
	MemHighEvents    int64     `json:"mem_high_events"`
	CPUUsageUsec     int64     `json:"cpu_usage_usec"`
	CPUPercent       float64   `json:"cpu_percent"`
	CPUThrottledUsec int64     `json:"cpu_throttled_usec"`
	IOReadBytes      int64     `json:"io_read_bytes"`
	IOWriteBytes     int64     `json:"io_write_bytes"`
	IOReadBPS        float64   `json:"io_read_bps"`
	IOWriteBPS       float64   `json:"io_write_bps"`
	PIDsCurrent      int64     `json:"pids_current"`
	NetRxBytes       int64     `json:"net_rx_bytes"`
	NetTxBytes       int64     `json:"net_tx_bytes"`
	NetRxBPS         float64   `json:"net_rx_bps"`
	NetTxBPS         float64   `json:"net_tx_bps"`
	DiskHomeBytes    int64     `json:"disk_home_bytes"`
	DiskSystemBytes  int64     `json:"disk_system_bytes"`
	DiskLimitBytes   int64     `json:"disk_limit_bytes"`
}

// CgroupSnapshot holds raw counter values read from a sandbox's cgroup v2 directory.
type CgroupSnapshot struct {
	MemCurrentBytes  int64
	MemPeakBytes     int64
	MemLimitBytes    int64
	MemHighEvents    int64
	CPUUsageUsec     int64
	CPUThrottledUsec int64
	IOReadBytes      int64
	IOWriteBytes     int64
	PIDsCurrent      int64
}

// NetCounters holds raw byte counters read from a sandbox's host-side veth interface.
type NetCounters struct {
	RxBytes int64
	TxBytes int64
}

// SandboxSource lists active sandboxes to sample.
type SandboxSource interface {
	List(ctx context.Context, filter sandbox.ListFilter) ([]*sandbox.Sandbox, error)
}

// CgroupReader reads raw cgroup v2 counters for a sandbox ID.
type CgroupReader interface {
	Read(sandboxID string) (CgroupSnapshot, error)
}

// NetReader reads host-side veth byte counters for a sandbox ID.
type NetReader interface {
	Read(sandboxID string) (NetCounters, error)
}

// DiskReader reads per-sandbox quota/disk usage (cached by the collector).
type DiskReader interface {
	Usage(ctx context.Context, sandboxID string) (*quota.Usage, error)
}

// Options configures a Collector.
type Options struct {
	Sandboxes    SandboxSource
	Cgroups      CgroupReader
	Net          NetReader
	Disk         DiskReader
	Interval     time.Duration
	RingCapacity int
	DiskCacheTTL time.Duration
	Now          func() time.Time
}
