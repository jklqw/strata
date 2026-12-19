package stats

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jklqw/strata/internal/sandbox"
)

// ParseSingleInt parses a single-line cgroup v2 integer file (e.g. memory.current, pids.current).
// Returns 0 for "max", empty, or unparseable values without erroring.
func ParseSingleInt(data []byte) int64 {
	s := strings.TrimSpace(string(data))
	if s == "" || s == "max" {
		return 0
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// ParseKeyValue parses a cgroup v2 "key value" file (e.g. cpu.stat, memory.events).
func ParseKeyValue(data []byte) map[string]int64 {
	out := make(map[string]int64)
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseInt(fields[1], 10, 64)
		if err != nil || v < 0 {
			continue
		}
		out[fields[0]] = v
	}
	return out
}

// ParseIOStat sums rbytes and wbytes across all devices in a cgroup v2 io.stat file.
func ParseIOStat(data []byte) (readBytes, writeBytes int64) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		for _, tok := range fields[1:] {
			if rest, ok := strings.CutPrefix(tok, "rbytes="); ok {
				if v, err := strconv.ParseInt(rest, 10, 64); err == nil && v >= 0 {
					readBytes += v
				}
			} else if rest, ok := strings.CutPrefix(tok, "wbytes="); ok {
				if v, err := strconv.ParseInt(rest, 10, 64); err == nil && v >= 0 {
					writeBytes += v
				}
			}
		}
	}
	return readBytes, writeBytes
}

// ParseCgroupFiles parses a map of filename->bytes into a CgroupSnapshot.
func ParseCgroupFiles(files map[string][]byte) CgroupSnapshot {
	var snap CgroupSnapshot
	snap.MemCurrentBytes = ParseSingleInt(files["memory.current"])
	snap.MemPeakBytes = ParseSingleInt(files["memory.peak"])
	snap.MemLimitBytes = ParseSingleInt(files["memory.max"])
	snap.PIDsCurrent = ParseSingleInt(files["pids.current"])
	if memEv := ParseKeyValue(files["memory.events"]); memEv != nil {
		snap.MemHighEvents = memEv["high"]
	}
	if cpuStat := ParseKeyValue(files["cpu.stat"]); cpuStat != nil {
		snap.CPUUsageUsec = cpuStat["usage_usec"]
		snap.CPUThrottledUsec = cpuStat["throttled_usec"]
	}
	snap.IOReadBytes, snap.IOWriteBytes = ParseIOStat(files["io.stat"])
	return snap
}

// RootedCgroupReader reads cgroup v2 scope files via os.OpenRoot (path-safe, no traversal).
type RootedCgroupReader struct {
	rootDir string
	slice   string
}

// NewRootedCgroupReader creates a cgroup v2 reader rooted at <rootDir>/<slice>.
func NewRootedCgroupReader(rootDir, slice string) *RootedCgroupReader {
	if strings.TrimSpace(rootDir) == "" {
		rootDir = "/sys/fs/cgroup"
	}
	if strings.TrimSpace(slice) == "" {
		slice = "strata.slice"
	}
	return &RootedCgroupReader{rootDir: rootDir, slice: slice}
}

var cgroupFilesToRead = []string{
	"memory.current",
	"memory.peak",
	"memory.max",
	"memory.events",
	"cpu.stat",
	"io.stat",
	"pids.current",
}

// Read reads raw cgroup v2 counters for sandboxID, returning ErrNotFound if the scope disappeared.
func (r *RootedCgroupReader) Read(sandboxID string) (CgroupSnapshot, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return CgroupSnapshot{}, err
	}
	sliceRoot, err := os.OpenRoot(filepath.Join(r.rootDir, r.slice))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return CgroupSnapshot{}, ErrNotFound
		}
		return CgroupSnapshot{}, err
	}
	defer func() { _ = sliceRoot.Close() }()

	scopeRoot, err := sliceRoot.OpenRoot(sandboxID + ".scope")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return CgroupSnapshot{}, ErrNotFound
		}
		return CgroupSnapshot{}, err
	}
	defer func() { _ = scopeRoot.Close() }()

	files := make(map[string][]byte, len(cgroupFilesToRead))
	for _, name := range cgroupFilesToRead {
		b, rErr := scopeRoot.ReadFile(name)
		if rErr != nil {
			// Optional files like memory.peak or io.stat may not exist on older kernels.
			continue
		}
		files[name] = b
	}
	return ParseCgroupFiles(files), nil
}

// SysfsNetReader reads host-side veth RX/TX counters from /sys/class/net/<iface>/statistics.
type SysfsNetReader struct {
	sysfsDir string
	ifName   func(sandboxID string) string
}

// NewSysfsNetReader creates a host-side veth statistics reader.
// ifName resolves a sandbox ID to its host-side veth interface name.
func NewSysfsNetReader(sysfsDir string, ifName func(sandboxID string) string) *SysfsNetReader {
	if strings.TrimSpace(sysfsDir) == "" {
		sysfsDir = "/sys/class/net"
	}
	return &SysfsNetReader{sysfsDir: sysfsDir, ifName: ifName}
}

// Read returns RX and TX byte counters for sandboxID's host-side veth.
func (r *SysfsNetReader) Read(sandboxID string) (NetCounters, error) {
	if r.ifName == nil {
		return NetCounters{}, ErrNotFound
	}
	name := strings.TrimSpace(r.ifName(sandboxID))
	if name == "" || strings.ContainsAny(name, "/\\\x00") || name == "." || name == ".." {
		return NetCounters{}, ErrNotFound
	}
	netRoot, err := os.OpenRoot(r.sysfsDir)
	if err != nil {
		return NetCounters{}, ErrNotFound
	}
	defer func() { _ = netRoot.Close() }()

	ifRoot, err := netRoot.OpenRoot(name)
	if err != nil {
		return NetCounters{}, ErrNotFound
	}
	defer func() { _ = ifRoot.Close() }()

	statRoot, err := ifRoot.OpenRoot("statistics")
	if err != nil {
		return NetCounters{}, ErrNotFound
	}
	defer func() { _ = statRoot.Close() }()

	rxRaw, rxErr := statRoot.ReadFile("rx_bytes")
	txRaw, txErr := statRoot.ReadFile("tx_bytes")
	if rxErr != nil && txErr != nil {
		return NetCounters{}, ErrNotFound
	}
	// Host-side veth RX = sandbox TX, host-side veth TX = sandbox RX.
	return NetCounters{
		RxBytes: ParseSingleInt(txRaw),
		TxBytes: ParseSingleInt(rxRaw),
	}, nil
}
