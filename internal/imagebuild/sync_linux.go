//go:build linux

package imagebuild

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

func syncFS() {
	unix.Sync()
}

func defaultIsRoot() bool {
	return os.Geteuid() == 0
}

func configureCmdGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
	cmd.WaitDelay = 5 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process == nil || cmd.Process.Pid <= 0 {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}

func defaultMountBind(src, dst string) error {
	return unix.Mount(src, dst, "", unix.MS_BIND, "")
}

func defaultUnmount(target string) error {
	if err := unix.Unmount(target, 0); err != nil {
		if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOENT) {
			return nil
		}
		if errors.Is(err, unix.EBUSY) {
			if dErr := unix.Unmount(target, unix.MNT_DETACH); dErr == nil {
				return nil
			}
		}
		return err
	}
	return nil
}

func isMounted(target string) (bool, error) {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false, err
	}
	cleanTarget := filepath.Clean(target)
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[4] == cleanTarget {
			return true, nil
		}
	}
	return false, nil
}

func listMountsUnder(root string) ([]string, error) {
	raw, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	cleanRoot := filepath.Clean(root)
	prefix := cleanRoot + string(filepath.Separator)
	var targets []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mp := fields[4]
		if mp == cleanRoot || strings.HasPrefix(mp, prefix) {
			targets = append(targets, mp)
		}
	}
	// Deepest paths first so nested mounts detach cleanly before parents.
	slices.SortFunc(targets, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(b, a)
	})
	return targets, nil
}

func hasSecurityCapability(path string) (bool, error) {
	_, err := unix.Lgetxattr(path, "security.capability", nil)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, unix.ENODATA) {
		return false, nil
	}
	return false, fmt.Errorf("lgetxattr security.capability on %q: %w", path, err)
}
