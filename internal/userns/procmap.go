package userns

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// Mapping represents a Linux uid_map / gid_map line: containerID hostID size.
type Mapping struct {
	ContainerID uint32 `json:"containerID"`
	HostID      uint32 `json:"hostID"`
	Size        uint32 `json:"size"`
}

// FormatMap formats one or more UID/GID mappings into kernel /proc/<pid>/{uid,gid}_map syntax.
func FormatMap(mappings []Mapping) (string, error) {
	if len(mappings) == 0 {
		return "", fmt.Errorf("%w: empty id map", ErrInvalidConfig)
	}
	var out string
	for _, m := range mappings {
		if m.Size == 0 {
			return "", fmt.Errorf("%w: mapping size must be > 0", ErrInvalidConfig)
		}
		out += fmt.Sprintf("%d %d %d\n", m.ContainerID, m.HostID, m.Size)
	}
	return out, nil
}

// WriteProcIDMaps writes /proc/<pid>/uid_map and /proc/<pid>/gid_map directly as root
// (required on Ubuntu 24.04 where apparmor_restrict_unprivileged_userns restricts newuidmap; ADR-0003).
// Leaves /proc/<pid>/setgroups allowed so sudo/apt work normally inside user namespaces.
func WriteProcIDMaps(pid int, uidBase, size uint32) error {
	return WriteProcIDMapsAt("/proc", pid, uidBase, size)
}

// WriteProcIDMapsAt is the testable variant accepting a custom procRoot directory.
func WriteProcIDMapsAt(procRoot string, pid int, uidBase, size uint32) error {
	if pid <= 0 {
		return fmt.Errorf("%w: invalid pid %d", ErrInvalidConfig, pid)
	}
	if size == 0 {
		size = DefaultRangeSize
	}
	line, err := FormatMap([]Mapping{{ContainerID: 0, HostID: uidBase, Size: size}})
	if err != nil {
		return err
	}

	pidDir := filepath.Join(filepath.Clean(procRoot), strconv.Itoa(pid))
	for _, name := range []string{"uid_map", "gid_map"} {
		target := filepath.Join(pidDir, name)
		if err := os.WriteFile(target, []byte(line), 0o600); err != nil { // #nosec G306 -- writing procfs map file directly
			return fmt.Errorf("write %s: %w", target, err)
		}
	}
	return nil
}
