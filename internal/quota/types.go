package quota

import (
	"errors"
	"time"
)

const (
	// ModeXFSPrjQuota uses native XFS project quotas (ADR-0004).
	ModeXFSPrjQuota = "xfs-prjquota"
	// ModeExt4PrjQuota uses ext4 project quotas via the same quotactl/FS_IOC_FSSETXATTR interface.
	ModeExt4PrjQuota = "ext4-prjquota"
	// ModeSoftDU is the dev-only unprivileged fallback that walks upper/ + work/ + home/.
	ModeSoftDU = "soft-du"

	// BBSize is the Linux quotactl Basic Block unit (512 bytes).
	BBSize uint64 = 512

	// DefaultProjIDBase is the default minimum allocated XFS project ID.
	DefaultProjIDBase uint32 = 10000

	// DefaultRebalanceInterval is the periodic background rebalance cadence (ADR-0012).
	DefaultRebalanceInterval = time.Second

	// MinInodesPerSandbox is the floor inode budget per sandbox.
	MinInodesPerSandbox uint64 = 8192

	// InodesPerMiB scales inode capacity linearly with disk_mb.
	InodesPerMiB uint64 = 256
)

var (
	// ErrInvalidConfig indicates invalid quota manager configuration.
	ErrInvalidConfig = errors.New("invalid quota configuration")
	// ErrUnsupported indicates the host filesystem or OS does not support project quotas.
	ErrUnsupported = errors.New("filesystem project quota unsupported")
	// ErrNotFound indicates missing sandbox or quota allocation.
	ErrNotFound = errors.New("quota allocation not found")
	// ErrQuotaExceeded indicates combined sandbox disk/inode limit exhaustion.
	ErrQuotaExceeded = errors.New("disk quota or space exceeded")
)

// Usage reports per-sandbox disk & inode accounting across System Diff and Home.
type Usage struct {
	SandboxID       string `json:"sandbox_id"`
	ProjIDSys       uint32 `json:"proj_id_sys"`
	ProjIDHome      uint32 `json:"proj_id_home"`
	SystemDiffBytes uint64 `json:"system_diff_bytes"`
	HomeBytes       uint64 `json:"home_bytes"`
	TotalBytes      uint64 `json:"total_bytes"`
	LimitBytes      uint64 `json:"limit_bytes"`
	SystemInodes    uint64 `json:"system_inodes"`
	HomeInodes      uint64 `json:"home_inodes"`
	InodeLimit      uint64 `json:"inode_limit"`
	SysHardBytes    uint64 `json:"sys_hard_bytes"`
	HomeHardBytes   uint64 `json:"home_hard_bytes"`
	UsagePct        int    `json:"usage_pct"`
	Mode            string `json:"mode"`
}

// RebalancePlan holds computed hard/soft block (512B BB) and inode limits for both projects.
type RebalancePlan struct {
	SysBlkSoftBB  uint64
	SysBlkHardBB  uint64
	SysInoSoft    uint64
	SysInoHard    uint64
	HomeBlkSoftBB uint64
	HomeBlkHardBB uint64
	HomeInoSoft   uint64
	HomeInoHard   uint64
	OverBudget    bool
}

// BudgetBytesFromMB converts limits.disk_mb to bytes safely.
func BudgetBytesFromMB(diskMB int64) uint64 {
	if diskMB <= 0 {
		return 0
	}
	return uint64(diskMB) * 1024 * 1024
}

// BudgetInodesFromMB derives the per-sandbox combined inode cap from limits.disk_mb.
func BudgetInodesFromMB(diskMB int64) uint64 {
	if diskMB <= 0 {
		return MinInodesPerSandbox
	}
	scaled := uint64(diskMB) * InodesPerMiB
	if scaled < MinInodesPerSandbox {
		return MinInodesPerSandbox
	}
	return scaled
}

// ComputeRebalance calculates dynamic elastic limits (ADR-0012) keeping sys+home within budgetBytes/budgetInodes.
// Never passes 0 as an active XFS hard limit (0 means unlimited in Q_XSETQLIM); clamps to max(1, currentBB/currentInodes).
func ComputeRebalance(budgetBytes, budgetInodes, sysBytes, homeBytes, sysInodes, homeInodes uint64) RebalancePlan {
	var plan RebalancePlan

	sysCurBB := bytesToBBCeil(sysBytes)
	homeCurBB := bytesToBBCeil(homeBytes)
	totalBytes := saturatingAdd(sysBytes, homeBytes)

	if totalBytes >= budgetBytes {
		plan.OverBudget = true
		plan.SysBlkHardBB = max(uint64(1), sysCurBB)
		plan.HomeBlkHardBB = max(uint64(1), homeCurBB)
	} else {
		remSysBB := (budgetBytes - homeBytes) / BBSize
		remHomeBB := (budgetBytes - sysBytes) / BBSize
		plan.SysBlkHardBB = max(uint64(1), max(sysCurBB, remSysBB))
		plan.HomeBlkHardBB = max(uint64(1), max(homeCurBB, remHomeBB))
	}
	plan.SysBlkSoftBB = plan.SysBlkHardBB
	plan.HomeBlkSoftBB = plan.HomeBlkHardBB

	totalInodes := saturatingAdd(sysInodes, homeInodes)
	if totalInodes >= budgetInodes {
		plan.OverBudget = true
		plan.SysInoHard = max(uint64(1), sysInodes)
		plan.HomeInoHard = max(uint64(1), homeInodes)
	} else {
		remSysIno := budgetInodes - homeInodes
		remHomeIno := budgetInodes - sysInodes
		plan.SysInoHard = max(uint64(1), max(sysInodes, remSysIno))
		plan.HomeInoHard = max(uint64(1), max(homeInodes, remHomeIno))
	}
	plan.SysInoSoft = plan.SysInoHard
	plan.HomeInoSoft = plan.HomeInoHard
	return plan
}

// ThresholdForUsage maps (totalBytes, limitBytes) into threshold buckets {0, 80, 95, 100}.
func ThresholdForUsage(totalBytes, limitBytes uint64) (pct int, bucket int) {
	if limitBytes == 0 {
		return 0, 0
	}
	if totalBytes >= limitBytes {
		raw := uint64(100)
		if totalBytes > limitBytes {
			quot := totalBytes / limitBytes
			if quot <= 1000 {
				raw = quot*100 + ((totalBytes%limitBytes)*100)/limitBytes
			} else {
				raw = 100000
			}
		}
		if raw > 100000 {
			raw = 100000
		}
		return int(raw), 100 // #nosec G115 -- clamped to <= 100000
	}
	// totalBytes < limitBytes: compute floor(totalBytes * 100 / limitBytes) without uint64 overflow.
	div := totalBytes / limitBytes
	rem := totalBytes % limitBytes
	rawPct := div*100 + (rem*100)/limitBytes
	if limitBytes > (^uint64(0))/100 {
		rawPct = (totalBytes / (limitBytes / 100))
	}
	if rawPct >= 100 {
		return 100, 100
	}
	pct = int(rawPct) // #nosec G115 -- guaranteed < 100
	switch {
	case pct >= 95:
		return pct, 95
	case pct >= 80:
		return pct, 80
	default:
		return pct, 0
	}
}

func bytesToBBCeil(b uint64) uint64 {
	if b == 0 {
		return 0
	}
	return (b + BBSize - 1) / BBSize
}

func saturatingAdd(a, b uint64) uint64 {
	sum := a + b
	if sum < a {
		return ^uint64(0)
	}
	return sum
}
