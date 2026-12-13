//go:build !linux

package sandbox

import (
	"os"
	"path/filepath"
)

func ensureLayout(sandboxesDir, sandboxID string, _, _ uint32) error {
	return ensureLayoutWithMode(sandboxesDir, sandboxID, 0, 0, true)
}

func ensureColdLayout(sandboxesDir, sandboxID string) error {
	return ensureLayoutWithMode(sandboxesDir, sandboxID, 0, 0, false)
}

func ensureLayoutWithMode(sandboxesDir, sandboxID string, _, _ uint32, includeWarmDirs bool) error {
	base := filepath.Join(filepath.Clean(sandboxesDir), sandboxID)
	dirs := []string{"rootfs", "idmap", "bundle", "etc", "logs"}
	if includeWarmDirs {
		dirs = append([]string{"upper", "work", "home"}, dirs...)
	}
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(base, d), 0o755); err != nil {
			return err
		}
	}
	return nil
}

func writeFileBeneath(sandboxesDir, sandboxID, filename string, data []byte, mode uint32) error {
	target := filepath.Join(filepath.Clean(sandboxesDir), sandboxID, filename)
	return os.WriteFile(target, data, os.FileMode(mode))
}

func removeSandboxDir(sandboxesDir, sandboxID string) error {
	return os.RemoveAll(filepath.Join(filepath.Clean(sandboxesDir), sandboxID))
}
