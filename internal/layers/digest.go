package layers

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
)

type xattrKV struct {
	key   string
	value []byte
}

type entryStat struct {
	uid      uint32
	gid      uint32
	mode     uint32
	size     uint64
	devMajor uint32
	devMinor uint32
	mtimeSec int64
	mtimeNS  int64
	ctimeSec int64
	ctimeNS  int64
	xattrs   []xattrKV
}

// TreeStats summarizes the content size and entry count computed over a layer diff directory.
type TreeStats struct {
	SizeBytes  int64
	EntryCount int64
}

type walkedEntry struct {
	rel  string
	full string
	mode fs.FileMode
	fi   os.FileInfo
}

// ComputeTreeDigest computes the canonical SHA-256 tree digest over rootDir.
//
// Format ("strata-layer-tree-v1\0"): entries sorted lexicographically by POSIX relative path
// ("." for rootDir itself), encoding path, type, mode, uid, gid, type-specific payload
// (regular file size + SHA-256 content digest, symlink target, or device major/minor),
// and sorted extended attributes.
func ComputeTreeDigest(rootDir string) (string, TreeStats, error) {
	entries, err := collectSortedEntries(rootDir)
	if err != nil {
		return "", TreeStats{}, err
	}

	h := sha256.New()
	_, _ = h.Write([]byte("strata-layer-tree-v1\x00"))

	buf := make([]byte, 64*1024)
	var stats TreeStats

	for _, e := range entries {
		meta, err := lstatMeta(e.full, e.fi)
		if err != nil {
			return "", TreeStats{}, fmt.Errorf("stat entry %q: %w", e.rel, err)
		}
		etype := fileTypeTag(e.mode)

		writeLenStr(h, e.rel)
		writeLenStr(h, etype)
		writeU32(h, meta.mode)
		writeU32(h, meta.uid)
		writeU32(h, meta.gid)

		switch etype {
		case "reg":
			fhash, fsize, err := hashFileStream(e.full, buf)
			if err != nil {
				return "", TreeStats{}, fmt.Errorf("hash file %q: %w", e.rel, err)
			}
			writeU64(h, fsize)
			_, _ = h.Write(fhash[:])
			if fsize > uint64(1<<62) {
				return "", TreeStats{}, fmt.Errorf("file %q exceeds int64 budget", e.rel)
			}
			stats.SizeBytes += int64(fsize) // #nosec G115 -- range checked above
		case "sym":
			target, err := os.Readlink(e.full)
			if err != nil {
				return "", TreeStats{}, fmt.Errorf("readlink %q: %w", e.rel, err)
			}
			writeLenStr(h, target)
		case "chr", "blk":
			writeU32(h, meta.devMajor)
			writeU32(h, meta.devMinor)
		}

		writeXattrs(h, meta.xattrs)
		stats.EntryCount++
	}

	return hex.EncodeToString(h.Sum(nil)), stats, nil
}

// ComputeStatDigest computes a fast metadata-only SHA-256 digest ("strata-layer-stat-v1\0")
// for cheap integrity verification on daemon mount without re-reading regular file payloads.
func ComputeStatDigest(rootDir string) (string, TreeStats, error) {
	entries, err := collectSortedEntries(rootDir)
	if err != nil {
		return "", TreeStats{}, err
	}

	h := sha256.New()
	_, _ = h.Write([]byte("strata-layer-stat-v1\x00"))
	var stats TreeStats

	for _, e := range entries {
		meta, err := lstatMeta(e.full, e.fi)
		if err != nil {
			return "", TreeStats{}, fmt.Errorf("stat entry %q: %w", e.rel, err)
		}
		etype := fileTypeTag(e.mode)

		writeLenStr(h, e.rel)
		writeLenStr(h, etype)
		writeU32(h, meta.mode)
		writeU32(h, meta.uid)
		writeU32(h, meta.gid)
		writeU64(h, meta.size)
		writeU32(h, meta.devMajor)
		writeU32(h, meta.devMinor)
		writeI64(h, meta.mtimeSec)
		writeI64(h, meta.mtimeNS)
		writeI64(h, meta.ctimeSec)
		writeI64(h, meta.ctimeNS)

		switch etype {
		case "reg":
			if meta.size > uint64(1<<62) {
				return "", TreeStats{}, fmt.Errorf("file %q exceeds int64 budget", e.rel)
			}
			stats.SizeBytes += int64(meta.size) // #nosec G115 -- range checked above
		case "sym":
			target, err := os.Readlink(e.full)
			if err != nil {
				return "", TreeStats{}, fmt.Errorf("readlink %q: %w", e.rel, err)
			}
			writeLenStr(h, target)
		}

		writeXattrs(h, meta.xattrs)
		stats.EntryCount++
	}

	return hex.EncodeToString(h.Sum(nil)), stats, nil
}

func collectSortedEntries(rootDir string) ([]walkedEntry, error) {
	cleanRoot := filepath.Clean(rootDir)
	info, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("lstat layer root %q: %w", cleanRoot, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("layer root %q is not a directory", cleanRoot)
	}

	var entries []walkedEntry
	err = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(cleanRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		entries = append(entries, walkedEntry{
			rel:  rel,
			full: path,
			mode: d.Type(),
			fi:   fi,
		})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk layer tree %q: %w", cleanRoot, err)
	}

	slices.SortFunc(entries, func(a, b walkedEntry) int {
		if a.rel < b.rel {
			return -1
		}
		if a.rel > b.rel {
			return 1
		}
		return 0
	})
	return entries, nil
}

func fileTypeTag(mode fs.FileMode) string {
	switch {
	case mode&os.ModeSymlink != 0:
		return "sym"
	case mode.IsDir():
		return "dir"
	case mode&os.ModeCharDevice != 0:
		return "chr"
	case mode&os.ModeDevice != 0:
		return "blk"
	case mode&os.ModeNamedPipe != 0:
		return "fifo"
	case mode&os.ModeSocket != 0:
		return "sock"
	default:
		return "reg"
	}
}

func hashFileStream(path string, buf []byte) ([32]byte, uint64, error) {
	f, err := os.Open(filepath.Clean(path)) // #nosec G304 -- reading validated tree walk entries
	if err != nil {
		return [32]byte{}, 0, err
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	var total uint64
	for {
		n, rErr := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			total += uint64(n) // #nosec G115 -- n > 0
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return [32]byte{}, 0, rErr
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, total, nil
}

func writeXattrs(h hash.Hash, attrs []xattrKV) {
	writeU32(h, uint32(len(attrs))) // #nosec G115 -- xattr count per inode fits uint32
	for _, kv := range attrs {
		writeLenStr(h, kv.key)
		writeLenBytes(h, kv.value)
	}
}

func writeU32(h hash.Hash, v uint32) {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	_, _ = h.Write(b[:])
}

func writeU64(h hash.Hash, v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	_, _ = h.Write(b[:])
}

func writeI64(h hash.Hash, v int64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(v)) // #nosec G115 -- intentional two's complement bit encoding
	_, _ = h.Write(b[:])
}

func writeLenStr(h hash.Hash, s string) {
	writeU32(h, uint32(len(s))) // #nosec G115 -- path/attr names fit uint32
	_, _ = h.Write([]byte(s))
}

func writeLenBytes(h hash.Hash, b []byte) {
	writeU32(h, uint32(len(b))) // #nosec G115 -- attr values fit uint32
	_, _ = h.Write(b)
}
