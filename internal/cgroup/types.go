package cgroup

import (
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"github.com/jklqw/strata/internal/events"
)

const (
	// DefaultRootDir is the unified cgroup v2 mountpoint on Linux.
	DefaultRootDir = "/sys/fs/cgroup"
	// DefaultSliceName is the parent cgroup slice containing per-sandbox scopes (§9.5).
	DefaultSliceName = "strata.slice"
	// DefaultDaemonSliceName is the protected slice holding stratad itself (§9.5).
	DefaultDaemonSliceName = "strata-daemon.slice"

	// cpuPeriodUS is the cgroup v2 cfs quota period (100ms).
	cpuPeriodUS int64 = 100_000
	// minCPUQuotaUS is the minimum kernel-accepted cpu.max quota (1ms).
	minCPUQuotaUS int64 = 1_000
	// pageSizeBytes aligns memory.high down to Linux 4 KiB page boundaries.
	pageSizeBytes int64 = 4096
)

var (
	// ErrInvalidConfig indicates invalid cgroup manager options or parameters.
	ErrInvalidConfig = errors.New("invalid cgroup configuration")
	// ErrNotFound indicates a sandbox cgroup scope does not exist.
	ErrNotFound = errors.New("cgroup scope not found")
	// ErrTimeout indicates waiting for a cgroup state transition (e.g. freeze/thaw/drain) timed out.
	ErrTimeout = errors.New("cgroup operation timed out")
	// ErrUnsupportedOS indicates cgroups v2 management is only supported on Linux.
	ErrUnsupportedOS = errors.New("cgroup v2 requires Linux")
)

// Options configures a cgroup v2 Manager.
type Options struct {
	RootDir        string
	Slice          string
	DaemonSlice    string
	DataDir        string
	Bus            *events.Bus
	Logger         *slog.Logger
	DefaultIORBPS  int64
	DefaultIOWBPS  int64
	DefaultIORIOPS int64
	DefaultIOWIOPS int64
}

// MemorySpec contains resolved cgroup v2 memory control values in bytes.
type MemorySpec struct {
	MaxBytes  int64
	HighBytes int64
	SwapMax   int64
	OOMGroup  int
}

// CPUSpec contains resolved cgroup v2 CPU bandwidth, burst, and weight values.
type CPUSpec struct {
	QuotaUS  int64
	PeriodUS int64
	BurstUS  int64
	Weight   int64
}

// MemoryEvents captures parsed counters from cgroup v2 memory.events.
type MemoryEvents struct {
	Low          uint64 `json:"low"`
	High         uint64 `json:"high"`
	Max          uint64 `json:"max"`
	OOM          uint64 `json:"oom"`
	OOMKill      uint64 `json:"oom_kill"`
	OOMGroupKill uint64 `json:"oom_group_kill"`
}

// ComputeMemorySpec converts memory_mb to cgroup v2 memory.max, ~90% page-aligned memory.high,
// swap=0, and oom.group=1 (§9.5).
func ComputeMemorySpec(memoryMB int64) MemorySpec {
	if memoryMB <= 0 {
		return MemorySpec{SwapMax: 0, OOMGroup: 1}
	}
	maxBytes := memoryMB * 1024 * 1024
	highRaw := (maxBytes * 9) / 10
	highAligned := highRaw &^ (pageSizeBytes - 1)
	if highAligned < pageSizeBytes && maxBytes >= pageSizeBytes {
		highAligned = pageSizeBytes
	}
	if highAligned > maxBytes {
		highAligned = maxBytes
	}
	return MemorySpec{
		MaxBytes:  maxBytes,
		HighBytes: highAligned,
		SwapMax:   0,
		OOMGroup:  1,
	}
}

// ComputeCPUSpec converts cpu_millis and cpu_burst_millis into cgroup v2 cpu.max,
// clamped cpu.max.burst (kernel requires 0 <= burst <= quota), and cpu.weight [10..10000].
func ComputeCPUSpec(cpuMillis, cpuBurstMillis int64) CPUSpec {
	if cpuMillis <= 0 {
		return CPUSpec{}
	}
	quotaUS := (cpuMillis * cpuPeriodUS) / 1000
	if quotaUS < minCPUQuotaUS {
		quotaUS = minCPUQuotaUS
	}

	var burstUS int64
	if cpuBurstMillis > cpuMillis {
		burstUS = ((cpuBurstMillis - cpuMillis) * cpuPeriodUS) / 1000
	}
	if burstUS < 0 {
		burstUS = 0
	}
	// Linux kernel rejects cpu.max.burst > quota with EINVAL.
	if burstUS > quotaUS {
		burstUS = quotaUS
	}

	weight := cpuMillis / 10
	if weight < 10 {
		weight = 10
	}
	if weight > 10000 {
		weight = 10000
	}

	return CPUSpec{
		QuotaUS:  quotaUS,
		PeriodUS: cpuPeriodUS,
		BurstUS:  burstUS,
		Weight:   weight,
	}
}

// ParseMemoryEvents decodes cgroup v2 memory.events key/value lines.
func ParseMemoryEvents(raw string) MemoryEvents {
	var out MemoryEvents
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "low":
			out.Low = v
		case "high":
			out.High = v
		case "max":
			out.Max = v
		case "oom":
			out.OOM = v
		case "oom_kill":
			out.OOMKill = v
		case "oom_group_kill":
			out.OOMGroupKill = v
		}
	}
	return out
}

// ParseFreezeState parses `frozen 0|1` from cgroup.events.
func ParseFreezeState(raw string) (bool, error) {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "frozen" {
			switch fields[1] {
			case "1":
				return true, nil
			case "0":
				return false, nil
			default:
				return false, fmt.Errorf("unexpected cgroup.events frozen value %q", fields[1])
			}
		}
	}
	return false, fmt.Errorf("cgroup.events missing frozen field")
}

func validateSliceSegment(seg string) error {
	if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\\x00 ") {
		return fmt.Errorf("%w: invalid slice segment %q", ErrInvalidConfig, seg)
	}
	return nil
}
