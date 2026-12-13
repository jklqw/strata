//go:build !linux

package oci

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// writeSandboxFileRooted writes files atomically on non-Linux hosts (for CLI/unit tests).
func writeSandboxFileRooted(sandboxDir, subDir, filename string, data []byte, mode uint32, _ uint32) (string, error) {
	cleanRoot := filepath.Clean(sandboxDir)
	if !filepath.IsAbs(cleanRoot) {
		return "", fmt.Errorf("sandbox dir must be absolute: %q", sandboxDir)
	}
	for _, seg := range []string{subDir, filename} {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, "/\\\x00") {
			return "", fmt.Errorf("unsafe path segment %q", seg)
		}
	}
	dir := filepath.Join(cleanRoot, subDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	dst := filepath.Join(dir, filename)
	tmp := filepath.Join(dir, "."+filename+".tmp")
	if err := os.WriteFile(tmp, data, os.FileMode(mode)); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return dst, nil
}
