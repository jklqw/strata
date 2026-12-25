//go:build linux

package testharness

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ProbeHost captures Linux host kernel resources relevant to Strata leak detection.
func ProbeHost(ctx context.Context, opts Options) (Snapshot, error) {
	var snap Snapshot

	miRaw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return Snapshot{}, fmt.Errorf("read mountinfo: %w", err)
	}
	snap.Mounts = ParseMountInfo(string(miRaw))

	if entries, err := os.ReadDir("/run/netns"); err == nil {
		for _, e := range entries {
			snap.NetNS = append(snap.NetNS, e.Name())
		}
	}

	if out, err := runCmd(ctx, "ip", "-o", "link", "show"); err == nil {
		snap.Links = ParseLinks(out)
	}

	snap.Cgroups = listStrataCgroups(opts.CgroupPrefixes)

	if out, err := runCmd(ctx, "nft", "list", "ruleset"); err == nil {
		snap.NFTRules = ParseNFTables(out, opts.NFTablePrefix)
	}

	if out, err := runCmd(ctx, "tc", "qdisc", "show"); err == nil {
		snap.TCQdiscs = ParseTCQdiscs(out)
	}

	snap.Processes = listStrataProcesses(opts)
	snap.TestDirs = listTestDirs(opts)
	snap.QuotaProjIDs = listActiveXFSProjIDs(ctx, opts.DataDir)

	return snap, nil
}

func listTestDirs(opts Options) []string {
	if opts.DataDir == "" {
		return nil
	}
	var out []string
	tmpDir := filepath.Join(opts.DataDir, "tmp")
	if entries, err := os.ReadDir(tmpDir); err == nil {
		for _, e := range entries {
			if hasAnyPrefix(e.Name(), opts.TestDirPrefixes) {
				out = append(out, filepath.Join(tmpDir, e.Name()))
			}
		}
	}
	sbDir := filepath.Join(opts.DataDir, "sandboxes")
	if entries, err := os.ReadDir(sbDir); err == nil {
		for _, e := range entries {
			out = append(out, filepath.Join(sbDir, e.Name()))
		}
	}
	return out
}

func listActiveXFSProjIDs(ctx context.Context, dataDir string) []string {
	if dataDir == "" {
		return nil
	}
	var st unix.Statfs_t
	if err := unix.Statfs(dataDir, &st); err != nil || st.Type != unix.XFS_SUPER_MAGIC {
		return nil
	}
	// Trigger deferred inode inactivation so just-deleted sandboxes settle cleanly.
	if fd, err := unix.Open(dataDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0); err == nil {
		_ = unix.Syncfs(fd)
		_ = unix.Close(fd)
	}
	out, err := runCmd(ctx, "xfs_quota", "-x", "-c", "report -p -bi -N", dataDir)
	if err != nil {
		return nil
	}
	return ParseXFSQuotaReport(out)
}

func listStrataCgroups(prefixes []string) []string {
	const root = "/sys/fs/cgroup"
	var found []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || p == root {
			return nil
		}
		base := d.Name()
		lower := strings.ToLower(base)
		matched := strings.Contains(lower, "strata")
		if !matched {
			for _, pref := range prefixes {
				if pref != "" && strings.HasPrefix(base, pref) {
					matched = true
					break
				}
			}
		}
		if matched {
			found = append(found, p)
		}
		return nil
	})
	return found
}

func listStrataProcesses(opts Options) []string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	selfPID := os.Getpid()
	ppid := os.Getppid()
	var found []string

	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 || pid == selfPID || pid == ppid {
			continue
		}
		cmdBytes, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline")) // #nosec G304 -- scanning procfs PID entries
		if err != nil {
			continue
		}
		cmdline := strings.TrimSpace(strings.ReplaceAll(string(cmdBytes), "\x00", " "))
		cgBytes, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cgroup")) // #nosec G304 -- scanning procfs PID cgroup
		cg := strings.TrimSpace(string(cgBytes))

		// Ignore the test runner / shell wrappers invoking go test.
		if strings.Contains(cmdline, ".test ") || strings.Contains(cmdline, "go test") {
			continue
		}

		matched := false
		for _, m := range opts.ProcessMarkers {
			if m != "" && (strings.Contains(cmdline, m) || strings.Contains(cg, m)) {
				matched = true
				break
			}
		}
		if !matched && strings.Contains(strings.ToLower(cg), "strata") {
			matched = true
		}
		if matched {
			found = append(found, fmt.Sprintf("pid=%d cmd=%q cgroup=%q", pid, cmdline, cg))
		}
	}
	return found
}

func runCmd(ctx context.Context, name string, args ...string) (string, error) {
	resolved, err := exec.LookPath(name)
	if err != nil {
		for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
			cand := filepath.Join(dir, name)
			if _, statErr := os.Stat(cand); statErr == nil {
				resolved = cand
				break
			}
		}
		if resolved == "" {
			return "", err
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, resolved, args...).CombinedOutput() // #nosec G204 -- fixed diagnostic command
	return string(out), err
}
