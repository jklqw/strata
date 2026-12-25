package host

import (
	"context"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/jklqw/strata/internal/api"
	"github.com/jklqw/strata/internal/config"
)

// Status represents the outcome of a single host capability check.
type Status string

const (
	// StatusPass indicates the host satisfies the check requirement.
	StatusPass Status = "pass"
	// StatusWarn indicates a non-fatal warning (e.g. unencrypted data dir or dev-only mode).
	StatusWarn Status = "warn"
	// StatusFail indicates a blocking host incompatibility.
	StatusFail Status = "fail"
)

// Check records the outcome and remediation guidance for one host probe.
type Check struct {
	Name        string `json:"name"`
	Status      Status `json:"status"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

// Report matches the JSON payload returned by GET /v1/host and `strata doctor -o json`.
type Report struct {
	Hostname      string            `json:"hostname"`
	Kernel        string            `json:"kernel"`
	Arch          string            `json:"arch"`
	Driver        string            `json:"driver"`
	QuotaMode     string            `json:"quota_mode"`
	DataDir       string            `json:"data_dir"`
	CPUCores      int               `json:"cpu_cores"`
	MemoryTotalMB int64             `json:"memory_total_mb"`
	DiskTotalMB   int64             `json:"disk_total_mb"`
	DiskFreeMB    int64             `json:"disk_free_mb"`
	ChecksPassed  bool              `json:"checks_passed"`
	Checks        []Check           `json:"checks,omitempty"`
	Labels        map[string]string `json:"labels,omitempty"`
}

// MountEntry describes a parsed entry from /proc/self/mountinfo.
type MountEntry struct {
	MountPoint   string
	Source       string
	FSType       string
	MountOptions []string
	SuperOptions []string
}

// ToolInfo captures the discovery result for an external host binary.
type ToolInfo struct {
	Found   bool
	Path    string
	Version string
	Err     string
}

// QuotaState captures parsed `xfs_quota -x -c state` project quota flags.
type QuotaState struct {
	Found              bool
	ProjectAccounting  bool
	ProjectEnforcement bool
	Err                string
}

// Snapshot holds raw host observations used by Evaluate so unit tests can supply fixtures.
type Snapshot struct {
	OS                     string
	Hostname               string
	KernelRelease          string
	Arch                   string
	CPUCores               int
	MemoryTotalMB          int64
	DiskTotalMB            int64
	DiskFreeMB             int64
	OverlaySupported       bool
	MountVersion           string
	IDMapProbeTried        bool
	IDMapProbeErr          string
	CgroupUnified          bool
	CgroupControllers      []string
	CgroupSubtree          []string
	CgroupFiles            []string
	DataMount              *MountEntry
	XFSQuotaState          QuotaState
	DualProjIDTried        bool
	DualProjIDOK           bool
	DualProjIDErr          string
	IPForward              *int
	PingGroupRange         string
	MaxUserNS              *int
	UnprivUserNSClone      *int
	AppArmorRestrictUserNS *int
	Tools                  map[string]ToolInfo
	Encrypted              bool
	EncryptionMethod       string
	KeysProviderChecked    bool
	KeysProviderOK         bool
	KeysProviderMethod     string
	KeysProviderErr        string
	OOMScoreAdj            *int
	Labels                 map[string]string
}

// Evaluate checks a host Snapshot against Strata's configured runtime and quota requirements.
func Evaluate(cfg *config.Config, snap Snapshot) Report {
	if cfg == nil {
		cfg = config.Default()
	}
	labels := make(map[string]string, len(snap.Labels)+4)
	for k, v := range snap.Labels {
		labels[k] = v
	}

	checks := []Check{
		evalKernel(snap),
		evalOverlayIDMap(snap),
		evalCgroupsV2(snap),
		evalFilesystemQuota(cfg, snap),
		evalSysctlNet(snap),
		evalUserNSAppArmor(snap, labels),
		evalRuntimeTools(cfg, snap),
		evalStorageEncryption(cfg, snap, labels),
		evalKeysProvider(snap, labels),
		evalHostReservation(cfg, snap),
		evalDaemonProtection(snap),
	}

	passed := true
	for _, c := range checks {
		if c.Status == StatusFail {
			passed = false
			break
		}
	}

	return Report{
		Hostname:      snap.Hostname,
		Kernel:        snap.KernelRelease,
		Arch:          snap.Arch,
		Driver:        cfg.Runtime.Driver,
		QuotaMode:     cfg.Quota.Mode,
		DataDir:       cfg.DataDir,
		CPUCores:      snap.CPUCores,
		MemoryTotalMB: snap.MemoryTotalMB,
		DiskTotalMB:   snap.DiskTotalMB,
		DiskFreeMB:    snap.DiskFreeMB,
		ChecksPassed:  passed,
		Checks:        checks,
		Labels:        labels,
	}
}

func evalKernel(snap Snapshot) Check {
	if snap.OS != "" && snap.OS != "linux" {
		return Check{
			Name:        "kernel",
			Status:      StatusFail,
			Message:     fmt.Sprintf("unsupported OS %q (stratad requires Linux >= 5.19)", snap.OS),
			Remediation: "run stratad on Ubuntu 24.04 LTS or Linux kernel >= 6.1",
		}
	}
	maj, min, ok := ParseKernelVersion(snap.KernelRelease)
	if !ok {
		return Check{
			Name:        "kernel",
			Status:      StatusFail,
			Message:     fmt.Sprintf("unable to parse kernel version %q", snap.KernelRelease),
			Remediation: "verify /proc/sys/kernel/osrelease is readable and Linux >= 5.19",
		}
	}
	if maj < 5 || (maj == 5 && min < 19) {
		return Check{
			Name:        "kernel",
			Status:      StatusFail,
			Message:     fmt.Sprintf("kernel %s (%d.%d) is older than minimum 5.19 required for idmapped overlayfs", snap.KernelRelease, maj, min),
			Remediation: "upgrade host kernel to >= 6.1 (Ubuntu 24.04 LTS recommended)",
		}
	}
	if maj < 6 || (maj == 6 && min < 1) {
		return Check{
			Name:        "kernel",
			Status:      StatusWarn,
			Message:     fmt.Sprintf("kernel %s meets minimum 5.19 for idmapped overlayfs, but >= 6.1 is recommended", snap.KernelRelease),
			Remediation: "upgrade to Linux kernel >= 6.1 for target production baseline",
		}
	}
	return Check{
		Name:    "kernel",
		Status:  StatusPass,
		Message: fmt.Sprintf("kernel %s satisfies >= 6.1 target", snap.KernelRelease),
	}
}

func evalOverlayIDMap(snap Snapshot) Check {
	if snap.OS != "" && snap.OS != "linux" {
		return Check{
			Name:    "overlay_idmap",
			Status:  StatusFail,
			Message: "overlayfs and X-mount.idmap require Linux",
		}
	}
	if !snap.OverlaySupported {
		return Check{
			Name:        "overlay_idmap",
			Status:      StatusFail,
			Message:     "overlay filesystem not present in /proc/filesystems",
			Remediation: "load the overlay kernel module (`modprobe overlay`)",
		}
	}
	if snap.IDMapProbeTried {
		if snap.IDMapProbeErr != "" {
			return Check{
				Name:        "overlay_idmap",
				Status:      StatusFail,
				Message:     fmt.Sprintf("live X-mount.idmap + overlay probe failed: %s", snap.IDMapProbeErr),
				Remediation: "ensure kernel >= 5.19, util-linux >= 2.39, and overlayfs idmapped lower support",
			}
		}
		return Check{
			Name:    "overlay_idmap",
			Status:  StatusPass,
			Message: "overlayfs supported and live X-mount.idmap + overlay probe passed",
		}
	}
	if snap.MountVersion != "" {
		maj, min, ok := ParseUtilLinuxMountVersion(snap.MountVersion)
		if ok && (maj < 2 || (maj == 2 && min < 39)) {
			return Check{
				Name:        "overlay_idmap",
				Status:      StatusFail,
				Message:     fmt.Sprintf("util-linux %d.%d is older than 2.39 needed for X-mount.idmap", maj, min),
				Remediation: "upgrade util-linux/mount to >= 2.39",
			}
		}
	}
	return Check{
		Name:    "overlay_idmap",
		Status:  StatusPass,
		Message: "overlayfs supported (run as root for live X-mount.idmap mount probe)",
	}
}

func evalCgroupsV2(snap Snapshot) Check {
	if !snap.CgroupUnified {
		return Check{
			Name:        "cgroups_v2",
			Status:      StatusFail,
			Message:     "/sys/fs/cgroup is not unified cgroup2fs",
			Remediation: "boot with unified cgroup v2 hierarchy (systemd.unified_cgroup_hierarchy=1)",
		}
	}
	requiredCtrls := []string{"memory", "cpu", "io", "pids", "cpuset"}
	var missingCtrls []string
	for _, c := range requiredCtrls {
		if !slices.Contains(snap.CgroupControllers, c) {
			missingCtrls = append(missingCtrls, c)
		}
	}
	if len(missingCtrls) > 0 {
		return Check{
			Name:        "cgroups_v2",
			Status:      StatusFail,
			Message:     fmt.Sprintf("missing cgroup v2 controllers: %s", strings.Join(missingCtrls, ", ")),
			Remediation: "enable memory, cpu, io, pids, cpuset controllers in kernel / cgroup subtree_control",
		}
	}
	if len(snap.CgroupFiles) > 0 {
		requiredFiles := []string{"cgroup.freeze", "cpu.max.burst", "memory.events", "memory.oom.group", "memory.swap.max"}
		var missingFiles []string
		for _, f := range requiredFiles {
			if !slices.Contains(snap.CgroupFiles, f) {
				missingFiles = append(missingFiles, f)
			}
		}
		if len(missingFiles) > 0 {
			return Check{
				Name:        "cgroups_v2",
				Status:      StatusFail,
				Message:     fmt.Sprintf("missing required cgroup v2 control files: %s", strings.Join(missingFiles, ", ")),
				Remediation: "verify kernel >= 5.19 with cgroup_no_v1=all and swapaccount=1 if needed",
			}
		}
	}
	return Check{
		Name:    "cgroups_v2",
		Status:  StatusPass,
		Message: "unified cgroup v2 with controllers (memory, cpu, io, pids, cpuset) and freeze/burst/oom controls",
	}
}

func evalFilesystemQuota(cfg *config.Config, snap Snapshot) Check {
	if snap.DataMount != nil && snap.DataMount.FSType == "btrfs" {
		return Check{
			Name:        "filesystem_quota",
			Status:      StatusFail,
			Message:     fmt.Sprintf("data_dir %s is on btrfs, which is unsupported by Strata (ADR-0004: qgroup lag and missing dual upper/home project split)", cfg.DataDir),
			Remediation: "mount an XFS filesystem with `prjquota` at " + cfg.DataDir,
		}
	}

	switch cfg.Quota.Mode {
	case "soft-du":
		return Check{
			Name:        "filesystem_quota",
			Status:      StatusWarn,
			Message:     "quota.mode=soft-du is dev-only (no hard ENOSPC enforcement; O(N) du scans on upper/+home/)",
			Remediation: "use XFS mounted with `prjquota` and `quota.mode: xfs-prjquota` for production (ADR-0004)",
		}
	case "xfs-prjquota":
		if snap.DataMount == nil {
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     fmt.Sprintf("unable to determine filesystem mount for data_dir %s", cfg.DataDir),
				Remediation: "ensure data_dir or parent directory exists on an XFS filesystem mounted with `prjquota`",
			}
		}
		if snap.DataMount.FSType != "xfs" {
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     fmt.Sprintf("data_dir %s is on %s (%s), expected xfs for quota.mode=xfs-prjquota", cfg.DataDir, snap.DataMount.FSType, snap.DataMount.MountPoint),
				Remediation: "format and mount an XFS volume with `-o prjquota` at " + cfg.DataDir,
			}
		}
		if !hasMountOption(snap.DataMount, "prjquota") || hasMountOption(snap.DataMount, "noquota") {
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     fmt.Sprintf("XFS mount %s lacks active `prjquota` mount option (options: %s)", snap.DataMount.MountPoint, strings.Join(snap.DataMount.SuperOptions, ",")),
				Remediation: "remount/mount XFS volume with `-o prjquota`",
			}
		}
		if t, ok := snap.Tools["xfs_quota"]; !ok || !t.Found {
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     "xfs_quota binary not found (required for quota.mode=xfs-prjquota)",
				Remediation: "install `xfsprogs` package",
			}
		}
		if snap.XFSQuotaState.Err != "" {
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     fmt.Sprintf("xfs_quota state check failed on %s: %s", snap.DataMount.MountPoint, snap.XFSQuotaState.Err),
				Remediation: "verify XFS prjquota accounting and enforcement are enabled",
			}
		}
		if snap.XFSQuotaState.Found && (!snap.XFSQuotaState.ProjectAccounting || !snap.XFSQuotaState.ProjectEnforcement) {
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     fmt.Sprintf("XFS project quota not enforcing on %s (accounting=%t, enforcement=%t)", snap.DataMount.MountPoint, snap.XFSQuotaState.ProjectAccounting, snap.XFSQuotaState.ProjectEnforcement),
				Remediation: "mount XFS with `prjquota` (not `pqnoenforce`) so Accounting=ON and Enforcement=ON",
			}
		}
		if snap.DualProjIDTried && !snap.DualProjIDOK {
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     fmt.Sprintf("XFS dual project ID probe failed: %s", snap.DualProjIDErr),
				Remediation: "ensure `chattr -p <id> +P` and separate project IDs for upper+work vs home work on " + snap.DataMount.MountPoint,
			}
		}
		extra := "mount option prjquota active"
		if snap.DualProjIDTried && snap.DualProjIDOK {
			extra = "Accounting=ON, Enforcement=ON, dual project IDs (upper+work & home) verified"
		}
		return Check{
			Name:    "filesystem_quota",
			Status:  StatusPass,
			Message: fmt.Sprintf("XFS prjquota ready on %s (%s)", snap.DataMount.MountPoint, extra),
		}
	case "ext4-prjquota":
		if snap.DataMount == nil || snap.DataMount.FSType != "ext4" {
			fs := "unknown"
			if snap.DataMount != nil {
				fs = snap.DataMount.FSType
			}
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     fmt.Sprintf("data_dir %s is on %s, expected ext4 for quota.mode=ext4-prjquota", cfg.DataDir, fs),
				Remediation: "mount ext4 with project quota enabled (`tune2fs -O project,quota`, `-o prjquota`)",
			}
		}
		if !hasMountOption(snap.DataMount, "prjquota") {
			return Check{
				Name:        "filesystem_quota",
				Status:      StatusFail,
				Message:     fmt.Sprintf("ext4 mount %s lacks `prjquota` option", snap.DataMount.MountPoint),
				Remediation: "enable `tune2fs -O project,quota` and mount with `-o prjquota`",
			}
		}
		return Check{
			Name:    "filesystem_quota",
			Status:  StatusPass,
			Message: fmt.Sprintf("ext4 prjquota active on %s", snap.DataMount.MountPoint),
		}
	default:
		return Check{
			Name:    "filesystem_quota",
			Status:  StatusFail,
			Message: fmt.Sprintf("unsupported quota mode %q", cfg.Quota.Mode),
		}
	}
}

func evalSysctlNet(snap Snapshot) Check {
	var warnings []string

	if snap.IPForward == nil {
		warnings = append(warnings, "net.ipv4.ip_forward unreadable")
	} else if *snap.IPForward != 1 {
		warnings = append(warnings, fmt.Sprintf("net.ipv4.ip_forward=%d (must be 1 for sandbox outbound NAT)", *snap.IPForward))
	}

	low, high, ok := ParsePingGroupRange(snap.PingGroupRange)
	if !ok {
		warnings = append(warnings, "net.ipv4.ping_group_range unreadable")
	} else if low > 0 || high < 65534 {
		warnings = append(warnings, fmt.Sprintf("net.ipv4.ping_group_range=%d..%d excludes unprivileged UIDs (stratad configures 0 2147483647 per netns)", low, high))
	}

	if len(warnings) > 0 {
		return Check{
			Name:        "sysctl_net",
			Status:      StatusWarn,
			Message:     strings.Join(warnings, "; "),
			Remediation: "stratad temporarily sets net.ipv4.ip_forward=1 at startup (restored on clean shutdown) and per-netns ping_group_range; or persist `sysctl -w net.ipv4.ip_forward=1`",
		}
	}
	return Check{
		Name:    "sysctl_net",
		Status:  StatusPass,
		Message: fmt.Sprintf("net.ipv4.ip_forward=1 and ping_group_range=%d %d", low, high),
	}
}

func evalUserNSAppArmor(snap Snapshot, labels map[string]string) Check {
	if snap.MaxUserNS == nil || *snap.MaxUserNS <= 0 {
		val := "<missing>"
		if snap.MaxUserNS != nil {
			val = strconv.Itoa(*snap.MaxUserNS)
		}
		return Check{
			Name:        "userns_apparmor",
			Status:      StatusFail,
			Message:     fmt.Sprintf("user.max_user_namespaces=%s disables user namespaces", val),
			Remediation: "set `sysctl -w user.max_user_namespaces=31427` (or >= 1000)",
		}
	}

	aaState := "absent"
	if snap.AppArmorRestrictUserNS != nil {
		if *snap.AppArmorRestrictUserNS == 1 {
			aaState = "restricted(1)"
			labels["apparmor_userns"] = "restricted"
		} else {
			aaState = fmt.Sprintf("unrestricted(%d)", *snap.AppArmorRestrictUserNS)
			labels["apparmor_userns"] = "unrestricted"
		}
	} else {
		labels["apparmor_userns"] = "absent"
	}

	if snap.UnprivUserNSClone != nil && *snap.UnprivUserNSClone == 0 {
		return Check{
			Name:        "userns_apparmor",
			Status:      StatusWarn,
			Message:     fmt.Sprintf("kernel.unprivileged_userns_clone=0; max_user_namespaces=%d, apparmor_restrict_unprivileged_userns=%s", *snap.MaxUserNS, aaState),
			Remediation: "root `stratad` uses direct uid_map writes; set kernel.unprivileged_userns_clone=1 if unprivileged tools need userns",
		}
	}

	return Check{
		Name:    "userns_apparmor",
		Status:  StatusPass,
		Message: fmt.Sprintf("max_user_namespaces=%d; apparmor_restrict_unprivileged_userns=%s (root daemon maps UIDs via /proc/<pid>/uid_map per ADR-0003)", *snap.MaxUserNS, aaState),
	}
}

func runtimeBinaryName(cfg *config.Config) string {
	if cfg.Runtime.Binary != "" {
		return cfg.Runtime.Binary
	}
	if cfg.Runtime.Driver != "" {
		return cfg.Runtime.Driver
	}
	return "crun"
}

func evalRuntimeTools(cfg *config.Config, snap Snapshot) Check {
	req := []string{runtimeBinaryName(cfg), "nft", "tc", "ip"}
	var missing []string
	var versions []string
	for _, name := range req {
		info, ok := snap.Tools[name]
		if !ok || !info.Found {
			missing = append(missing, name)
			continue
		}
		if info.Version != "" {
			versions = append(versions, fmt.Sprintf("%s (%s)", name, info.Version))
		} else {
			versions = append(versions, name)
		}
	}
	if len(missing) > 0 {
		return Check{
			Name:        "runtime_tools",
			Status:      StatusFail,
			Message:     fmt.Sprintf("missing required runtime/network binaries: %s", strings.Join(missing, ", ")),
			Remediation: "install configured OCI runtime (`crun`/`runc`/`runsc`), `nftables`, and `iproute2` (`ip`, `tc`)",
		}
	}
	return Check{
		Name:    "runtime_tools",
		Status:  StatusPass,
		Message: fmt.Sprintf("required tools present: %s", strings.Join(versions, ", ")),
	}
}

func evalStorageEncryption(cfg *config.Config, snap Snapshot, labels map[string]string) Check {
	if snap.Encrypted {
		method := snap.EncryptionMethod
		if method == "" {
			method = "encrypted"
		}
		labels["storage_encryption"] = method
		return Check{
			Name:    "storage_encryption",
			Status:  StatusPass,
			Message: fmt.Sprintf("data_dir %s resides on encrypted storage (%s)", cfg.DataDir, method),
		}
	}
	labels["storage_encryption"] = "none"
	return Check{
		Name:        "storage_encryption",
		Status:      StatusWarn,
		Message:     fmt.Sprintf("data_dir %s is NOT on encrypted storage (no dm-crypt/LUKS or fscrypt detected); plaintext of running sandboxes sits on this disk", cfg.DataDir),
		Remediation: "place data_dir on dm-crypt/LUKS or fscrypt encrypted storage in production (§6.1)",
	}
}

func evalKeysProvider(snap Snapshot, labels map[string]string) Check {
	if !snap.KeysProviderChecked {
		return Check{
			Name:        "keys_provider",
			Status:      StatusWarn,
			Message:     "keys provider check was not executed",
			Remediation: "run `strata doctor` on the Linux host to verify keys.local.master_key_file or keys.http reachability",
		}
	}
	method := snap.KeysProviderMethod
	if method == "" {
		method = "local"
	}
	if !snap.KeysProviderOK || snap.KeysProviderErr != "" {
		labels["keys_provider"] = "error"
		msg := snap.KeysProviderErr
		if msg == "" {
			msg = fmt.Sprintf("keys provider (%s) is not usable", method)
		}
		return Check{
			Name:        "keys_provider",
			Status:      StatusFail,
			Message:     msg,
			Remediation: "for keys.type=local create a 32-byte mode 0600 key owned by the daemon user; for keys.type=http verify url, token_file, ca, and /v1/keys:derive reachability",
		}
	}
	labels["keys_provider"] = method
	return Check{
		Name:    "keys_provider",
		Status:  StatusPass,
		Message: fmt.Sprintf("keys provider (%s) is usable", method),
	}
}

func hasMountOption(m *MountEntry, opt string) bool {
	return slices.Contains(m.SuperOptions, opt) || slices.Contains(m.MountOptions, opt)
}

// ParseKernelVersion extracts major and minor integers from a Linux release string like "6.8.0-147-generic".
func ParseKernelVersion(rel string) (major, minor int, ok bool) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return 0, 0, false
	}
	parts := strings.Split(rel, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	maj, err := strconv.Atoi(digitsPrefix(parts[0]))
	if err != nil {
		return 0, 0, false
	}
	min, err := strconv.Atoi(digitsPrefix(parts[1]))
	if err != nil {
		return 0, 0, false
	}
	return maj, min, true
}

func digitsPrefix(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return s[:i]
		}
	}
	return s
}

// ParseMountInfo parses /proc/self/mountinfo lines.
func ParseMountInfo(content string) []MountEntry {
	var out []MountEntry
	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		sep := slices.Index(fields, "-")
		if sep < 6 || sep+3 > len(fields) {
			continue
		}
		mountPoint := unescapeOctal(fields[4])
		mountOpts := strings.Split(fields[5], ",")
		fsType := fields[sep+1]
		source := unescapeOctal(fields[sep+2])
		var superOpts []string
		if sep+3 < len(fields) {
			superOpts = strings.Split(fields[sep+3], ",")
		}
		out = append(out, MountEntry{
			MountPoint:   path.Clean(mountPoint),
			Source:       source,
			FSType:       fsType,
			MountOptions: mountOpts,
			SuperOptions: superOpts,
		})
	}
	return out
}

func unescapeOctal(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctDigit(s[i+1]) && isOctDigit(s[i+2]) && isOctDigit(s[i+3]) {
			v, err := strconv.ParseUint(s[i+1:i+4], 8, 8)
			if err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctDigit(c byte) bool {
	return c >= '0' && c <= '7'
}

// MatchMount returns the mount entry whose mountpoint is the longest path prefix of targetPath.
func MatchMount(entries []MountEntry, targetPath string) *MountEntry {
	target := path.Clean(targetPath)
	var best *MountEntry
	bestLen := -1
	for i := range entries {
		mp := entries[i].MountPoint
		if mp == "" {
			continue
		}
		matched := false
		if mp == "/" {
			matched = strings.HasPrefix(target, "/")
		} else if target == mp || strings.HasPrefix(target, mp+"/") {
			matched = true
		}
		if matched && len(mp) >= bestLen {
			bestLen = len(mp)
			entry := entries[i]
			best = &entry
		}
	}
	return best
}

// ParsePingGroupRange parses `/proc/sys/net/ipv4/ping_group_range` ("0\t2147483647").
func ParsePingGroupRange(raw string) (low, high int64, ok bool) {
	fields := strings.Fields(raw)
	if len(fields) != 2 {
		return 0, 0, false
	}
	l, err1 := strconv.ParseInt(fields[0], 10, 64)
	h, err2 := strconv.ParseInt(fields[1], 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return l, h, true
}

// ParseXFSQuotaState parses `xfs_quota -x -c state <mount>` output for Project quota accounting/enforcement.
func ParseXFSQuotaState(output string) QuotaState {
	var st QuotaState
	inProject := false
	for _, line := range strings.Split(output, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "Project quota state") {
			inProject = true
			st.Found = true
			continue
		}
		if strings.HasPrefix(trim, "User quota state") || strings.HasPrefix(trim, "Group quota state") {
			inProject = false
			continue
		}
		if !inProject {
			continue
		}
		if strings.HasPrefix(trim, "Accounting:") {
			st.ProjectAccounting = strings.Contains(trim, "ON")
		}
		if strings.HasPrefix(trim, "Enforcement:") {
			st.ProjectEnforcement = strings.Contains(trim, "ON")
		}
	}
	return st
}

// ParseUtilLinuxMountVersion parses `mount --version` strings like "mount from util-linux 2.39.3 ...".
func ParseUtilLinuxMountVersion(output string) (major, minor int, ok bool) {
	idx := strings.Index(output, "util-linux ")
	if idx < 0 {
		return 0, 0, false
	}
	rest := output[idx+len("util-linux "):]
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return 0, 0, false
	}
	return ParseKernelVersion(fields[0])
}

// evalHostReservation verifies configured host.reserve_* values leave positive allocatable capacity.
func evalHostReservation(cfg *config.Config, snap Snapshot) Check {
	if cfg == nil {
		return Check{Name: "host_reservation", Status: StatusPass, Message: "no config supplied"}
	}
	totalCPUMillis := int64(snap.CPUCores) * 1000
	switch {
	case snap.MemoryTotalMB > 0 && cfg.Host.ReserveMemMB >= snap.MemoryTotalMB:
		return Check{
			Name:        "host_reservation",
			Status:      StatusFail,
			Message:     fmt.Sprintf("host.reserve_mem_mb (%d) >= host memory (%d MiB)", cfg.Host.ReserveMemMB, snap.MemoryTotalMB),
			Remediation: "Lower host.reserve_mem_mb below total host RAM.",
		}
	case totalCPUMillis > 0 && cfg.Host.ReserveCPUMillis >= totalCPUMillis:
		return Check{
			Name:        "host_reservation",
			Status:      StatusFail,
			Message:     fmt.Sprintf("host.reserve_cpu_millis (%d) >= host CPU (%d millis)", cfg.Host.ReserveCPUMillis, totalCPUMillis),
			Remediation: "Lower host.reserve_cpu_millis below total host CPU.",
		}
	case snap.DiskTotalMB > 0 && cfg.Host.ReserveDiskMB >= snap.DiskTotalMB:
		return Check{
			Name:        "host_reservation",
			Status:      StatusFail,
			Message:     fmt.Sprintf("host.reserve_disk_mb (%d) >= host disk (%d MiB)", cfg.Host.ReserveDiskMB, snap.DiskTotalMB),
			Remediation: "Lower host.reserve_disk_mb below total data disk size.",
		}
	}
	return Check{
		Name:   "host_reservation",
		Status: StatusPass,
		Message: fmt.Sprintf("reserved mem=%dMiB cpu=%dm disk=%dMiB",
			cfg.Host.ReserveMemMB, cfg.Host.ReserveCPUMillis, cfg.Host.ReserveDiskMB),
	}
}

// evalDaemonProtection reports whether stratad has OOM-killer protection configured.
func evalDaemonProtection(snap Snapshot) Check {
	if snap.OOMScoreAdj == nil {
		return Check{
			Name:        "daemon_protection",
			Status:      StatusWarn,
			Message:     "daemon OOMScoreAdjust not readable",
			Remediation: "Deploy stratad via deploy/stratad.service (OOMScoreAdjust=-500).",
		}
	}
	if *snap.OOMScoreAdj < 0 {
		return Check{
			Name:    "daemon_protection",
			Status:  StatusPass,
			Message: fmt.Sprintf("daemon oom_score_adj=%d (protected)", *snap.OOMScoreAdj),
		}
	}
	return Check{
		Name:        "daemon_protection",
		Status:      StatusWarn,
		Message:     fmt.Sprintf("daemon oom_score_adj=%d (>= 0, not protected from OOM killer)", *snap.OOMScoreAdj),
		Remediation: "Deploy stratad via deploy/stratad.service with Slice=strata-daemon.slice and OOMScoreAdjust=-500.",
	}
}

// NewHandler serves GET /v1/host with live host probe results.
func NewHandler(cfg *config.Config, checkFn func(context.Context, *config.Config) (Report, error)) http.Handler {
	if checkFn == nil {
		checkFn = CheckHost
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rep, err := checkFn(r.Context(), cfg)
		if err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "host_probe_failed", "failed to inspect host capabilities", err.Error())
			return
		}
		api.WriteJSON(w, http.StatusOK, rep)
	})
}
