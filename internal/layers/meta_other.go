//go:build !linux

package layers

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func lstatMeta(_ string, fi os.FileInfo) (entryStat, error) {
	return entryStat{
		mode:     uint32(fi.Mode().Perm()), // #nosec G115 -- Perm() fits in 9 bits
		size:     uint64(max(fi.Size(), 0)),
		mtimeSec: fi.ModTime().Unix(),
		mtimeNS:  int64(fi.ModTime().Nanosecond()),
	}, nil
}

func readFileBeneath(dirPath, rel string, maxBytes int64) ([]byte, error) {
	if strings.Contains(rel, "/") || strings.Contains(rel, "\\") || rel == ".." || rel == "." {
		return nil, fmt.Errorf("invalid relative path %q", rel)
	}
	f, err := os.Open(filepath.Join(dirPath, rel)) // #nosec G304 -- validated single path segment
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if maxBytes > 0 {
		return io.ReadAll(io.LimitReader(f, maxBytes))
	}
	return io.ReadAll(f)
}
