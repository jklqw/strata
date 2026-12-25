//go:build linux

package host

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jklqw/strata/internal/config"
	"github.com/jklqw/strata/internal/keys"
)

const cgroup2SuperMagic = 0x63677270

// ProbeResources reads total host RAM and DataDir filesystem space without creating
// temporary mounts, directories, or subprocesses (safe for fast admission checks).
func ProbeResources(cfg *config.Config) (memTotalMB, diskTotalMB, diskFreeMB int64) {
	if cfg == nil {
		cfg = config.Default()
	}
	memTotalMB = readMemTotalMB()
	diskTotalMB, diskFreeMB = readDiskMB(nearestExistingDir(cfg.DataDir))
	return memTotalMB, diskTotalMB, diskFreeMB
}

// CheckHost probes the local Linux host and returns an evaluated capability Report.
func CheckHost(ctx context.Context, cfg *config.Config) (Report, error) {
	if cfg == nil {
		cfg = config.Default()
	}
	snap := ProbeOS(ctx, cfg)
	return Evaluate(cfg, snap), nil
}

// ProbeOS collects raw capability telemetry from procfs, sysfs, mountinfo, and host tools.
func ProbeOS(ctx context.Context, cfg *config.Config) Snapshot {
	snap := Snapshot{
		OS:       runtime.GOOS,
		Arch:     runtime.GOARCH,
		CPUCores: runtime.NumCPU(),
		Tools:    make(map[string]ToolInfo),
		Labels:   make(map[string]string),
	}

	if hn, err := os.Hostname(); err == nil {
		snap.Hostname = hn
	}
	if rel, err := readTrim("/proc/sys/kernel/osrelease"); err == nil {
		snap.KernelRelease = rel
	}
	snap.MemoryTotalMB = readMemTotalMB()

	existingDataDir := nearestExistingDir(cfg.DataDir)
	snap.DiskTotalMB, snap.DiskFreeMB = readDiskMB(existingDataDir)

	if fsRaw, err := readTrim("/proc/filesystems"); err == nil {
		for _, line := range strings.Split(fsRaw, "\n") {
			fields := strings.Fields(line)
			if slices.Contains(fields, "overlay") {
				snap.OverlaySupported = true
				break
			}
		}
	}

	if out, err := runCmd(ctx, "mount", "--version"); err == nil {
		snap.MountVersion = out
	}

	if os.Geteuid() == 0 && snap.OverlaySupported {
		snap.IDMapProbeTried = true
		if err := probeIDMappedOverlay(ctx); err != nil {
			snap.IDMapProbeErr = err.Error()
		}
	}

	probeCgroups(&snap)

	if miRaw, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		entries := ParseMountInfo(string(miRaw))
		snap.DataMount = MatchMount(entries, existingDataDir)
	}

	toolsToProbe := []string{runtimeBinaryName(cfg), "nft", "tc", "ip", "xfs_quota"}
	for _, name := range toolsToProbe {
		if name == "" {
			continue
		}
		snap.Tools[name] = probeTool(ctx, name)
	}

	if snap.DataMount != nil && snap.DataMount.FSType == "xfs" && snap.Tools["xfs_quota"].Found && os.Geteuid() == 0 {
		if out, err := runCmd(ctx, snap.Tools["xfs_quota"].Path, "-x", "-c", "state", snap.DataMount.MountPoint); err != nil {
			snap.XFSQuotaState.Err = fmt.Sprintf("%v: %s", err, out)
		} else {
			snap.XFSQuotaState = ParseXFSQuotaState(out)
		}

		if cfg.Quota.Mode == "xfs-prjquota" {
			snap.DualProjIDTried = true
			probeBase := existingDataDir
			if cfg.DataDir != "" {
				if _, err := os.Stat(cfg.DataDir); err == nil {
					probeBase = cfg.DataDir
				}
			}
			if err := probeXFSDualProjID(ctx, probeBase, cfg.Quota.ProjIDBase); err != nil {
				snap.DualProjIDErr = err.Error()
			} else {
				snap.DualProjIDOK = true
			}
		}
	}

	snap.IPForward = readIntPtr("/proc/sys/net/ipv4/ip_forward")
	if pgr, err := readTrim("/proc/sys/net/ipv4/ping_group_range"); err == nil {
		snap.PingGroupRange = pgr
	}
	snap.MaxUserNS = readIntPtr("/proc/sys/user/max_user_namespaces")
	snap.UnprivUserNSClone = readIntPtr("/proc/sys/kernel/unprivileged_userns_clone")
	snap.AppArmorRestrictUserNS = readIntPtr("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	snap.OOMScoreAdj = readIntPtr("/proc/self/oom_score_adj")

	snap.Encrypted, snap.EncryptionMethod = detectStorageEncryption(ctx, existingDataDir, snap.DataMount)
	probeKeysProvider(ctx, cfg, &snap)

	return snap
}

func probeKeysProvider(ctx context.Context, cfg *config.Config, snap *Snapshot) {
	snap.KeysProviderChecked = true
	if cfg == nil {
		snap.KeysProviderMethod = "local"
		snap.KeysProviderErr = "configuration is nil"
		return
	}
	ktype := strings.ToLower(strings.TrimSpace(cfg.Keys.Type))
	if ktype == "" {
		ktype = "local"
	}
	snap.KeysProviderMethod = ktype

	switch ktype {
	case "local":
		lp, err := keys.NewLocalProvider(cfg.Keys.Local.MasterKeyFile)
		if err != nil {
			snap.KeysProviderErr = err.Error()
			return
		}
		_ = lp.Close()
		snap.KeysProviderOK = true
	case "http":
		hp, err := keys.NewHTTPProvider(keys.HTTPConfig{
			URL:        cfg.Keys.HTTP.URL,
			TokenFile:  cfg.Keys.HTTP.TokenFile,
			CA:         cfg.Keys.HTTP.CA,
			Timeout:    5 * time.Second,
			MaxRetries: 0,
		})
		if err != nil {
			snap.KeysProviderErr = err.Error()
			return
		}
		defer func() { _ = hp.Close() }()
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		dk, err := hp.GetOwnerKey(probeCtx, "strata-doctor-probe", keys.PurposeEnc, 0)
		if err != nil {
			snap.KeysProviderErr = fmt.Sprintf("http keys provider probe failed: %v", err)
			return
		}
		dk.Zeroize()
		snap.KeysProviderOK = true
	default:
		snap.KeysProviderErr = fmt.Sprintf("unsupported keys.type %q", cfg.Keys.Type)
	}
}

func readTrim(p string) (string, error) {
	b, err := os.ReadFile(filepath.Clean(p)) // #nosec G304 -- reading fixed proc/sysfs paths
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func readIntPtr(p string) *int {
	s, err := readTrim(p)
	if err != nil {
		return nil
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return &v
}

func readMemTotalMB() int64 {
	raw, err := readTrim("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(raw, "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseInt(fields[1], 10, 64)
				if err == nil {
					return kb / 1024
				}
			}
		}
	}
	return 0
}

func readDiskMB(dir string) (totalMB, freeMB int64) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0
	}
	if st.Bsize <= 0 {
		return 0, 0
	}
	bsize := uint64(st.Bsize)
	total := (st.Blocks * bsize) / (1024 * 1024)
	avail := (st.Bavail * bsize) / (1024 * 1024)
	return int64(total), int64(avail) // #nosec G115 -- disk size in MiB fits int64
}

func nearestExistingDir(target string) string {
	if target == "" {
		return "/"
	}
	cur := filepath.Clean(target)
	for {
		info, err := os.Stat(cur)
		if err == nil && info.IsDir() {
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "/"
		}
		cur = parent
	}
}

func probeCgroups(snap *Snapshot) {
	var st unix.Statfs_t
	if err := unix.Statfs("/sys/fs/cgroup", &st); err == nil && st.Type == cgroup2SuperMagic {
		snap.CgroupUnified = true
	}
	if !snap.CgroupUnified {
		return
	}
	if ctrls, err := readTrim("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		snap.CgroupControllers = strings.Fields(ctrls)
	}
	if sub, err := readTrim("/sys/fs/cgroup/cgroup.subtree_control"); err == nil {
		snap.CgroupSubtree = strings.Fields(sub)
	}

	probeDir := "/sys/fs/cgroup/init.scope"
	if os.Geteuid() == 0 {
		if tmpCG, err := os.MkdirTemp("/sys/fs/cgroup", "strata-doctor-probe."); err == nil {
			defer func() { _ = os.Remove(tmpCG) }()
			probeDir = tmpCG
		}
	}
	entries, err := os.ReadDir(probeDir)
	if err == nil {
		for _, e := range entries {
			snap.CgroupFiles = append(snap.CgroupFiles, e.Name())
		}
	}
}

func probeIDMappedOverlay(ctx context.Context) error {
	tmpDir, err := os.MkdirTemp("", "strata-doctor-idmap-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	src := filepath.Join(tmpDir, "src")
	lower := filepath.Join(tmpDir, "lower")
	upper := filepath.Join(tmpDir, "upper")
	work := filepath.Join(tmpDir, "work")
	merged := filepath.Join(tmpDir, "merged")
	for _, d := range []string{src, lower, upper, work, merged} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(src, "probe"), []byte("ok"), 0o644); err != nil { // #nosec G306 -- ephemeral probe file
		return err
	}

	mountBin, err := lookPathSys("mount")
	if err != nil {
		return err
	}
	umountBin, err := lookPathSys("umount")
	if err != nil {
		return err
	}

	if out, err := runCmd(ctx, mountBin, "--bind", "-o", "X-mount.idmap=0:200000:65536", src, lower); err != nil {
		return fmt.Errorf("idmapped bind failed: %w (%s)", err, out)
	}
	defer func() {
		_, _ = runCmd(context.Background(), umountBin, lower)
	}()

	ovOpts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s,redirect_dir=off,metacopy=off,index=off,xino=off", lower, upper, work)
	if out, err := runCmd(ctx, mountBin, "-t", "overlay", "overlay", "-o", ovOpts, merged); err != nil {
		return fmt.Errorf("overlay mount over idmapped lower failed: %w (%s)", err, out)
	}
	defer func() {
		_, _ = runCmd(context.Background(), umountBin, merged)
	}()

	info, err := os.Stat(filepath.Join(merged, "probe"))
	if err != nil {
		return fmt.Errorf("stat idmapped probe file: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unexpected stat type")
	}
	if stat.Uid != 200000 {
		return fmt.Errorf("expected mapped uid 200000 in merged view, got %d", stat.Uid)
	}
	return nil
}

func probeXFSDualProjID(ctx context.Context, baseDir string, projBase uint32) error {
	chattrBin, err := lookPathSys("chattr")
	if err != nil {
		return fmt.Errorf("chattr missing: %w", err)
	}
	lsattrBin, err := lookPathSys("lsattr")
	if err != nil {
		return fmt.Errorf("lsattr missing: %w", err)
	}

	tmpDir, err := os.MkdirTemp(baseDir, ".strata-doctor-projid-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	upperDir := filepath.Join(tmpDir, "upper")
	workDir := filepath.Join(tmpDir, "work")
	homeDir := filepath.Join(tmpDir, "home")
	for _, d := range []string{upperDir, workDir, homeDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}

	sysID := projBase
	if sysID == 0 {
		sysID = 1000
	}
	homeID := sysID + 1

	sysIDStr := strconv.FormatUint(uint64(sysID), 10)
	homeIDStr := strconv.FormatUint(uint64(homeID), 10)

	if out, err := runCmd(ctx, chattrBin, "-p", sysIDStr, "+P", upperDir, workDir); err != nil {
		return fmt.Errorf("set proj_sys=%s failed: %w (%s)", sysIDStr, err, out)
	}
	if out, err := runCmd(ctx, chattrBin, "-p", homeIDStr, "+P", homeDir); err != nil {
		return fmt.Errorf("set proj_home=%s failed: %w (%s)", homeIDStr, err, out)
	}

	out, err := runCmd(ctx, lsattrBin, "-pd", upperDir, workDir, homeDir)
	if err != nil {
		return fmt.Errorf("lsattr -pd failed: %w (%s)", err, out)
	}
	if !strings.Contains(out, sysIDStr) || !strings.Contains(out, homeIDStr) {
		return fmt.Errorf("unexpected lsattr -pd output: %s", out)
	}
	return nil
}

func probeTool(ctx context.Context, name string) ToolInfo {
	resolved, err := lookPathSys(name)
	if err != nil {
		return ToolInfo{Found: false, Err: err.Error()}
	}
	arg := "--version"
	switch filepath.Base(name) {
	case "xfs_quota", "ip", "tc":
		arg = "-V"
	}
	out, _ := runCmd(ctx, resolved, arg)
	firstLine := strings.TrimSpace(strings.Split(out, "\n")[0])
	return ToolInfo{
		Found:   true,
		Path:    resolved,
		Version: firstLine,
	}
}

func lookPathSys(name string) (string, error) {
	if filepath.IsAbs(name) {
		st, err := os.Stat(name)
		if err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
			return "", fmt.Errorf("%s is not executable", name)
		}
		return name, nil
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := filepath.Join(dir, name)
		st, err := os.Stat(cand)
		if err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return cand, nil
		}
	}
	return "", fmt.Errorf("%s not found in PATH or system sbin dirs", name)
}

const defaultProbeCmdTimeout = 30 * time.Second

func runCmd(ctx context.Context, bin string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, defaultProbeCmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...) // #nosec G204 -- fixed internal host probe tools
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func detectStorageEncryption(ctx context.Context, dir string, mount *MountEntry) (bool, string) {
	if mount != nil {
		switch mount.FSType {
		case "ecryptfs", "fuse.gocryptfs":
			return true, mount.FSType
		}
		if mount.Source != "" && strings.HasPrefix(mount.Source, "/dev/") {
			if hasDMCryptAncestor(strings.TrimPrefix(mount.Source, "/dev/"), make(map[string]bool)) {
				return true, "dm-crypt"
			}
		}
	}

	if lsattrBin, err := lookPathSys("lsattr"); err == nil {
		if out, err := runCmd(ctx, lsattrBin, "-d", dir); err == nil {
			fields := strings.Fields(out)
			if len(fields) >= 1 && strings.Contains(fields[0], "E") {
				return true, "fscrypt"
			}
		}
	}
	return false, ""
}

func hasDMCryptAncestor(devName string, seen map[string]bool) bool {
	if devName == "" || seen[devName] {
		return false
	}
	seen[devName] = true

	resolved, err := filepath.EvalSymlinks(filepath.Join("/dev", devName))
	if err == nil && strings.HasPrefix(resolved, "/dev/") {
		devName = strings.TrimPrefix(resolved, "/dev/")
	}

	uuidPath := filepath.Join("/sys/class/block", devName, "dm", "uuid")
	if raw, err := readTrim(uuidPath); err == nil {
		if strings.HasPrefix(raw, "CRYPT-") {
			return true
		}
	}

	slavesDir := filepath.Join("/sys/class/block", devName, "slaves")
	entries, err := os.ReadDir(slavesDir)
	if err == nil {
		for _, e := range entries {
			if hasDMCryptAncestor(e.Name(), seen) {
				return true
			}
		}
	}
	return false
}
