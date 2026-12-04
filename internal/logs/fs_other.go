//go:build !linux

package logs

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func openDirRootNoSymlinks(absDir string) (*os.File, error) {
	return os.Open(filepath.Clean(absDir)) // #nosec G304 -- host-owned daemon log dir
}

func openBeneath(dir *os.File, rel string, flags int, mode uint64) (*os.File, error) {
	if strings.Contains(rel, "/") || strings.Contains(rel, "\\") || rel == "." || rel == ".." {
		return nil, fmt.Errorf("invalid relative log name %q", rel)
	}
	return os.OpenFile(filepath.Join(dir.Name(), rel), flags, os.FileMode(mode)) // #nosec G304,G115 -- non-Linux dev/test fallback
}

func renameBeneath(dir *os.File, oldRel, newRel string) error {
	return os.Rename(filepath.Join(dir.Name(), oldRel), filepath.Join(dir.Name(), newRel))
}

func unlinkBeneath(dir *os.File, rel string) error {
	return os.Remove(filepath.Join(dir.Name(), rel))
}

func ftruncateFile(f *os.File, length int64) error {
	return f.Truncate(length)
}
