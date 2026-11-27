// Package main implements the S010 checkpoint spike prototype: per-file
// manifest + FastCDC + zstd + XChaCha20-Poly1305 encrypted chunk store,
// round-trip equality verification (whiteouts, opaque dirs, xattrs, hardlinks,
// symlinks, sparse files, unicode names), and 1 GiB incremental measurement.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/jotfs/fastcdc-go"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/sys/unix"
)

const (
	blobMagic   = "STRB"
	blobVersion = byte(1)
	cipherXCh   = byte(1)
	compNone    = byte(0)
	compZstd    = byte(1)

	defaultAvgChunk = 1024 * 1024
	defaultMinChunk = 256 * 1024
	defaultMaxChunk = 4 * 1024 * 1024
)

// EntryKind classifies manifest entries.
type EntryKind string

const (
	// KindDir is a directory entry (possibly marked opaque for overlayfs).
	KindDir EntryKind = "dir"
	// KindFile is a regular file backed by content-defined chunks.
	KindFile EntryKind = "file"
	// KindSymlink is a symbolic link storing its raw target.
	KindSymlink EntryKind = "symlink"
	// KindHardlink references an earlier regular file entry sharing the same inode.
	KindHardlink EntryKind = "hardlink"
	// KindWhiteout is an overlayfs 0/0 character device whiteout marker.
	KindWhiteout EntryKind = "whiteout"
)

// ManifestEntry records unmapped metadata and chunk references for a single path.
type ManifestEntry struct {
	Path       string            `json:"path"`
	Kind       EntryKind         `json:"kind"`
	Mode       uint32            `json:"mode"`
	UID        uint32            `json:"uid"`
	GID        uint32            `json:"gid"`
	Size       int64             `json:"size"`
	MtimeNs    int64             `json:"mtime_ns"`
	LinkTarget string            `json:"link_target,omitempty"`
	Opaque     bool              `json:"opaque,omitempty"`
	Xattrs     map[string]string `json:"xattrs,omitempty"`
	Chunks     []string          `json:"chunks,omitempty"`
	Sparse     bool              `json:"sparse,omitempty"`
}

// Manifest is the decrypted checkpoint manifest payload.
type Manifest struct {
	Version    int             `json:"version"`
	OwnerID    string          `json:"owner_id"`
	Seq        uint64          `json:"seq"`
	CreatedUTC string          `json:"created_utc"`
	Entries    []ManifestEntry `json:"entries"`
}

// LocalIndexEntry caches file metadata -> chunk IDs to skip unchanged files incrementally.
type LocalIndexEntry struct {
	Ino     uint64   `json:"ino"`
	Size    int64    `json:"size"`
	MtimeNs int64    `json:"mtime_ns"`
	CtimeNs int64    `json:"ctime_ns"`
	Chunks  []string `json:"chunks"`
	Sparse  bool     `json:"sparse"`
}

// LocalIndex maps relative paths to cached chunk lists.
type LocalIndex map[string]LocalIndexEntry

type keySet struct {
	keyID     string
	kEnc      []byte
	kID       []byte
	kManifest []byte
}

func deriveKeys(master []byte, ownerID, keyID string) (*keySet, error) {
	derive := func(info string) ([]byte, error) {
		r := hkdf.New(sha256.New, master, []byte(ownerID), []byte(info))
		buf := make([]byte, 32)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}
	kEnc, err := derive("strata/v1/chunk-enc/" + ownerID)
	if err != nil {
		return nil, err
	}
	kID, err := derive("strata/v1/chunk-id/" + ownerID)
	if err != nil {
		return nil, err
	}
	kMan, err := derive("strata/v1/manifest/" + ownerID)
	if err != nil {
		return nil, err
	}
	return &keySet{keyID: keyID, kEnc: kEnc, kID: kID, kManifest: kMan}, nil
}

// BlobStore implements content-addressed opaque blob storage on local disk.
type BlobStore struct {
	dir           string
	uploadedBlobs int
	uploadedBytes int64
	reusedBlobs   int
}

// NewDiskBlobStore creates a sharded local disk blob store under dir.
func NewDiskBlobStore(dir string) (*BlobStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &BlobStore{dir: dir}, nil
}

func (b *BlobStore) blobPath(id string) string {
	return filepath.Join(b.dir, id[:2], id[2:4], id)
}

// Exists reports whether blob id is already stored locally.
func (b *BlobStore) Exists(id string) bool {
	_, err := os.Stat(b.blobPath(id))
	return err == nil
}

// PutIfMissing atomically stores blob under id if not already present.
func (b *BlobStore) PutIfMissing(id string, blob []byte) error {
	if b.Exists(id) {
		b.reusedBlobs++
		return nil
	}
	p := b.blobPath(id)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	b.uploadedBlobs++
	b.uploadedBytes += int64(len(blob))
	return nil
}

// Get reads the encrypted blob bytes for id.
func (b *BlobStore) Get(id string) ([]byte, error) {
	return os.ReadFile(b.blobPath(id))
}

// TotalDiskBytes computes total stored encrypted bytes and object count.
func (b *BlobStore) TotalDiskBytes() (int64, int, error) {
	var total int64
	var count int
	err := filepath.WalkDir(b.dir, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(d.Name(), ".tmp") {
			return err
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		total += info.Size()
		count++
		return nil
	})
	return total, count, err
}

func chunkID(kID, plaintext []byte) string {
	mac := hmac.New(sha256.New, kID)
	_, _ = mac.Write(plaintext)
	return hex.EncodeToString(mac.Sum(nil))
}

func sealBlob(ownerID, id string, keyID string, aeadKey, plaintext []byte, enc *zstd.Encoder) ([]byte, error) {
	comp := compNone
	payload := plaintext
	if len(plaintext) > 0 {
		z := enc.EncodeAll(plaintext, make([]byte, 0, len(plaintext)))
		if len(z) < len(plaintext) {
			comp = compZstd
			payload = z
		}
	}

	aead, err := chacha20poly1305.NewX(aeadKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	keyIDBytes := []byte(keyID)
	if len(keyIDBytes) > 255 {
		return nil, errors.New("keyID too long")
	}
	aad := []byte(ownerID + "|" + id + "|" + string(blobVersion))

	hdr := make([]byte, 0, 8+len(keyIDBytes)+len(nonce))
	hdr = append(hdr, blobMagic...)
	hdr = append(hdr, blobVersion, cipherXCh, comp, byte(len(keyIDBytes))) // #nosec G115 -- len(keyIDBytes) <= 255 verified above
	hdr = append(hdr, keyIDBytes...)
	hdr = append(hdr, nonce...)

	ciphertext := aead.Seal(nil, nonce, payload, aad)
	out := make([]byte, len(hdr)+len(ciphertext))
	copy(out, hdr)
	copy(out[len(hdr):], ciphertext)
	return out, nil
}

func openBlob(ownerID, id string, aeadKey, blob []byte, dec *zstd.Decoder) ([]byte, error) {
	if len(blob) < 8 {
		return nil, errors.New("blob too short")
	}
	if string(blob[:4]) != blobMagic {
		return nil, errors.New("invalid blob magic")
	}
	if blob[4] != blobVersion || blob[5] != cipherXCh {
		return nil, fmt.Errorf("unsupported version/cipher %d/%d", blob[4], blob[5])
	}
	comp := blob[6]
	keyIDLen := int(blob[7])
	pos := 8 + keyIDLen
	if len(blob) < pos+chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead {
		return nil, errors.New("truncated blob")
	}
	nonce := blob[pos : pos+chacha20poly1305.NonceSizeX]
	ct := blob[pos+chacha20poly1305.NonceSizeX:]

	aead, err := chacha20poly1305.NewX(aeadKey)
	if err != nil {
		return nil, err
	}
	aad := []byte(ownerID + "|" + id + "|" + string(blobVersion))
	payload, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("aead open failed: %w", err)
	}
	switch comp {
	case compNone:
		return payload, nil
	case compZstd:
		return dec.DecodeAll(payload, nil)
	default:
		return nil, fmt.Errorf("unknown compression %d", comp)
	}
}

func readXattrs(path string) (map[string]string, error) {
	sz, err := unix.Llistxattr(path, nil)
	if err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
			return nil, nil
		}
		return nil, err
	}
	if sz == 0 {
		return nil, nil
	}
	buf := make([]byte, sz)
	n, err := unix.Llistxattr(path, buf)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, rawName := range bytes.Split(buf[:n], []byte{0}) {
		if len(rawName) == 0 {
			continue
		}
		name := string(rawName)
		if !strings.HasPrefix(name, "user.") && name != "trusted.overlay.opaque" {
			continue
		}
		vsz, verr := unix.Lgetxattr(path, name, nil)
		if verr != nil {
			continue
		}
		val := make([]byte, vsz)
		vn, verr := unix.Lgetxattr(path, name, val)
		if verr != nil {
			continue
		}
		out[name] = hex.EncodeToString(val[:vn])
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// CheckpointSummary records checkpoint metrics.
type CheckpointSummary struct {
	RawBytes        int64
	ScannedFiles    int
	SkippedViaIndex int
	ChunksTotal     int
	UniqueNewChunks int
	ReusedChunks    int
	UploadedBytes   int64
	Elapsed         time.Duration
}

// CreateCheckpoint scans rootDir (subtracting uidOffset for unmapped IDs), chunks files, encrypts, and writes blobs.
func CreateCheckpoint(
	rootDir, ownerID string,
	seq uint64,
	uidOffset uint32,
	keys *keySet,
	bs *BlobStore,
	prevIndex LocalIndex,
) (*Manifest, LocalIndex, *CheckpointSummary, error) {
	t0 := time.Now()
	bs.uploadedBlobs = 0
	bs.uploadedBytes = 0
	bs.reusedBlobs = 0

	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { _ = enc.Close() }()

	type inodeKey struct {
		dev uint64
		ino uint64
	}
	seenInodes := make(map[inodeKey]string)
	newIndex := make(LocalIndex)
	var entries []ManifestEntry
	summary := &CheckpointSummary{}

	rootFS, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, nil, nil, err
	}
	defer func() { _ = rootFS.Close() }()

	err = filepath.WalkDir(rootDir, func(fullPath string, _ os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(rootDir, fullPath)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}

		var st syscall.Stat_t
		if err := syscall.Lstat(fullPath, &st); err != nil {
			return err
		}

		unmapUID := st.Uid
		if unmapUID >= uidOffset {
			unmapUID -= uidOffset
		}
		unmapGID := st.Gid
		if unmapGID >= uidOffset {
			unmapGID -= uidOffset
		}
		mtimeNs := st.Mtim.Sec*1e9 + st.Mtim.Nsec
		ctimeNs := st.Ctim.Sec*1e9 + st.Ctim.Nsec

		xattrs, err := readXattrs(fullPath)
		if err != nil {
			return err
		}

		entry := ManifestEntry{
			Path:    rel,
			Mode:    st.Mode & 0o7777,
			UID:     unmapUID,
			GID:     unmapGID,
			Size:    st.Size,
			MtimeNs: mtimeNs,
			Xattrs:  xattrs,
		}

		switch st.Mode & syscall.S_IFMT {
		case syscall.S_IFDIR:
			entry.Kind = KindDir
			if xattrs != nil && xattrs["trusted.overlay.opaque"] == hex.EncodeToString([]byte("y")) {
				entry.Opaque = true
			}
		case syscall.S_IFLNK:
			target, err := os.Readlink(fullPath)
			if err != nil {
				return err
			}
			entry.Kind = KindSymlink
			entry.LinkTarget = target
		case syscall.S_IFCHR:
			// OverlayFS whiteout is char device 0/0 (kernel leaves host UID/GID as 0:0).
			if unix.Major(st.Rdev) == 0 && unix.Minor(st.Rdev) == 0 {
				entry.Kind = KindWhiteout
				entry.UID = 0
				entry.GID = 0
			} else {
				return fmt.Errorf("unexpected char device %s rdev=%d", rel, st.Rdev)
			}
		case syscall.S_IFREG:
			ikey := inodeKey{dev: st.Dev, ino: st.Ino}
			if firstPath, ok := seenInodes[ikey]; ok {
				entry.Kind = KindHardlink
				entry.LinkTarget = firstPath
				entries = append(entries, entry)
				return nil
			}
			seenInodes[ikey] = rel
			entry.Kind = KindFile
			summary.ScannedFiles++
			summary.RawBytes += st.Size

			// Detect sparse allocation (`st.Blocks * 512 < st.Size`)
			isSparse := st.Size > 0 && st.Blocks*512 < st.Size

			if prev, ok := prevIndex[rel]; ok &&
				prev.Ino == st.Ino && prev.Size == st.Size &&
				prev.MtimeNs == mtimeNs && prev.CtimeNs == ctimeNs {
				// Fast incremental hit: reuse chunk IDs without re-reading file!
				allPresent := true
				for _, cid := range prev.Chunks {
					if !bs.Exists(cid) {
						allPresent = false
						break
					}
				}
				if allPresent {
					entry.Chunks = append([]string(nil), prev.Chunks...)
					entry.Sparse = prev.Sparse
					summary.SkippedViaIndex++
					summary.ChunksTotal += len(entry.Chunks)
					newIndex[rel] = prev
					entries = append(entries, entry)
					return nil
				}
			}

			f, err := rootFS.Open(rel)
			if err != nil {
				return err
			}
			c, err := fastcdc.NewChunker(f, fastcdc.Options{
				MinSize:     defaultMinChunk,
				AverageSize: defaultAvgChunk,
				MaxSize:     defaultMaxChunk,
			})
			if err != nil {
				_ = f.Close()
				return err
			}
			var chunkIDs []string
			for {
				ch, cerr := c.Next()
				if errors.Is(cerr, io.EOF) {
					break
				}
				if cerr != nil {
					_ = f.Close()
					return cerr
				}
				cid := chunkID(keys.kID, ch.Data)
				chunkIDs = append(chunkIDs, cid)
				if !bs.Exists(cid) {
					blob, serr := sealBlob(ownerID, cid, keys.keyID, keys.kEnc, ch.Data, enc)
					if serr != nil {
						_ = f.Close()
						return serr
					}
					if perr := bs.PutIfMissing(cid, blob); perr != nil {
						_ = f.Close()
						return perr
					}
				} else {
					bs.reusedBlobs++
				}
			}
			_ = f.Close()

			entry.Chunks = chunkIDs
			entry.Sparse = isSparse
			summary.ChunksTotal += len(chunkIDs)
			newIndex[rel] = LocalIndexEntry{
				Ino:     st.Ino,
				Size:    st.Size,
				MtimeNs: mtimeNs,
				CtimeNs: ctimeNs,
				Chunks:  chunkIDs,
				Sparse:  isSparse,
			}
		default:
			return fmt.Errorf("unsupported file type at %s: mode=%#o", rel, st.Mode)
		}

		entries = append(entries, entry)
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}

	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	man := &Manifest{
		Version:    1,
		OwnerID:    ownerID,
		Seq:        seq,
		CreatedUTC: time.Now().UTC().Format(time.RFC3339Nano),
		Entries:    entries,
	}

	// Encrypt and upload manifest blob too
	manBytes, err := json.Marshal(man)
	if err != nil {
		return nil, nil, nil, err
	}
	manID := chunkID(keys.kID, manBytes)
	manBlob, err := sealBlob(ownerID, manID, keys.keyID, keys.kManifest, manBytes, enc)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := bs.PutIfMissing(manID, manBlob); err != nil {
		return nil, nil, nil, err
	}

	summary.UniqueNewChunks = bs.uploadedBlobs
	summary.ReusedChunks = bs.reusedBlobs
	summary.UploadedBytes = bs.uploadedBytes
	summary.Elapsed = time.Since(t0)
	return man, newIndex, summary, nil
}

// isAllZero checks if buf consists solely of 0x00 bytes using 64-bit word scan.
func isAllZero(buf []byte) bool {
	i := 0
	for ; i+8 <= len(buf); i += 8 {
		if binary.LittleEndian.Uint64(buf[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < len(buf); i++ {
		if buf[i] != 0 {
			return false
		}
	}
	return true
}

// RestoreCheckpoint materializes manifest into targetDir, applying uidOffset.
func RestoreCheckpoint(
	man *Manifest,
	targetDir string,
	uidOffset uint32,
	allowPrivilegedWhiteouts bool,
	keys *keySet,
	bs *BlobStore,
) error {
	if err := os.MkdirAll(targetDir, 0o750); err != nil {
		return err
	}
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return err
	}
	defer dec.Close()

	// Pass 1: Directories (sorted shallowest first).
	for _, e := range man.Entries {
		if !filepath.IsLocal(e.Path) {
			return fmt.Errorf("unsafe manifest path %q", e.Path)
		}
		if e.Kind != KindDir {
			continue
		}
		dst := filepath.Join(targetDir, e.Path)
		if err := os.MkdirAll(dst, os.FileMode(e.Mode)); err != nil {
			return err
		}
	}

	// Pass 2: Files, symlinks, whiteouts (ordered).
	for _, e := range man.Entries {
		dst := filepath.Join(targetDir, e.Path)
		switch e.Kind {
		case KindDir, KindHardlink:
			continue
		case KindSymlink:
			if err := os.Symlink(e.LinkTarget, dst); err != nil {
				return err
			}
		case KindWhiteout:
			if !allowPrivilegedWhiteouts {
				continue
			}
			if err := syscall.Mknod(dst, syscall.S_IFCHR, 0); err != nil {
				return fmt.Errorf("mknod whiteout %s: %w", e.Path, err)
			}
		case KindFile:
			f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(e.Mode)) // #nosec G304 -- validated local manifest path under targetDir
			if err != nil {
				return err
			}
			var offset int64
			for _, cid := range e.Chunks {
				blob, err := bs.Get(cid)
				if err != nil {
					_ = f.Close()
					return err
				}
				plain, err := openBlob(man.OwnerID, cid, keys.kEnc, blob, dec)
				if err != nil {
					_ = f.Close()
					return err
				}
				// Preserve sparse holes by skipping 4 KiB zero blocks.
				if e.Sparse {
					const blockSz = 4096
					for pos := 0; pos < len(plain); pos += blockSz {
						end := min(pos+blockSz, len(plain))
						blk := plain[pos:end]
						if !isAllZero(blk) {
							if _, werr := f.WriteAt(blk, offset+int64(pos)); werr != nil {
								_ = f.Close()
								return werr
							}
						}
					}
				} else {
					if _, werr := f.Write(plain); werr != nil {
						_ = f.Close()
						return werr
					}
				}
				offset += int64(len(plain))
			}
			if e.Sparse || offset != e.Size {
				if err := f.Truncate(e.Size); err != nil {
					_ = f.Close()
					return err
				}
			}
			_ = f.Close()
		}
	}

	// Pass 3: Hardlinks (targets now exist).
	for _, e := range man.Entries {
		if e.Kind != KindHardlink {
			continue
		}
		if !filepath.IsLocal(e.LinkTarget) {
			return fmt.Errorf("unsafe hardlink target %q", e.LinkTarget)
		}
		if err := os.Link(filepath.Join(targetDir, e.LinkTarget), filepath.Join(targetDir, e.Path)); err != nil {
			return fmt.Errorf("hardlink %s -> %s: %w", e.Path, e.LinkTarget, err)
		}
	}

	// Pass 4: Metadata (mode, uid/gid, xattrs, mtime) in reverse order so dir mtimes stick.
	for i := len(man.Entries) - 1; i >= 0; i-- {
		e := man.Entries[i]
		if e.Kind == KindHardlink {
			continue
		}
		if e.Kind == KindWhiteout && !allowPrivilegedWhiteouts {
			continue
		}
		dst := filepath.Join(targetDir, e.Path)
		if e.Kind != KindWhiteout && (uidOffset > 0 || os.Geteuid() == 0) {
			_ = unix.Lchown(dst, int(e.UID+uidOffset), int(e.GID+uidOffset))
		}
		if e.Kind != KindSymlink {
			_ = os.Chmod(dst, os.FileMode(e.Mode))
		}
		for k, hexVal := range e.Xattrs {
			val, herr := hex.DecodeString(hexVal)
			if herr != nil {
				return herr
			}
			if !allowPrivilegedWhiteouts && strings.HasPrefix(k, "trusted.") {
				continue
			}
			if xerr := unix.Lsetxattr(dst, k, val, 0); xerr != nil {
				return fmt.Errorf("setxattr %s=%s: %w", e.Path, k, xerr)
			}
		}
		ts := []unix.Timespec{
			unix.NsecToTimespec(e.MtimeNs),
			unix.NsecToTimespec(e.MtimeNs),
		}
		_ = unix.UtimesNanoAt(unix.AT_FDCWD, dst, ts, unix.AT_SYMLINK_NOFOLLOW)
	}
	return nil
}

// VerifyTreesEqual compares two restored/original directory trees byte-for-byte and metadata-for-metadata.
func VerifyTreesEqual(dirA, dirB string, checkWhiteoutsAndTrusted bool) error {
	collect := func(root string) (map[string]ManifestEntry, error) {
		rootFS, err := os.OpenRoot(root)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rootFS.Close() }()

		m := make(map[string]ManifestEntry)
		inoToPath := make(map[uint64]string)
		err = filepath.WalkDir(root, func(p string, _ os.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			rel, _ := filepath.Rel(root, p)
			if rel == "." {
				return nil
			}
			var st syscall.Stat_t
			if err := syscall.Lstat(p, &st); err != nil {
				return err
			}
			xa, err := readXattrs(p)
			if err != nil {
				return err
			}
			if !checkWhiteoutsAndTrusted && xa != nil {
				delete(xa, "trusted.overlay.opaque")
				if len(xa) == 0 {
					xa = nil
				}
			}
			me := ManifestEntry{
				Path:    rel,
				Mode:    st.Mode & 0o7777,
				UID:     st.Uid,
				GID:     st.Gid,
				Size:    st.Size,
				MtimeNs: st.Mtim.Sec*1e9 + st.Mtim.Nsec,
				Xattrs:  xa,
			}
			switch st.Mode & syscall.S_IFMT {
			case syscall.S_IFDIR:
				me.Kind = KindDir
			case syscall.S_IFLNK:
				me.Kind = KindSymlink
				t, _ := os.Readlink(p)
				me.LinkTarget = t
			case syscall.S_IFCHR:
				me.Kind = KindWhiteout
			case syscall.S_IFREG:
				if first, ok := inoToPath[st.Ino]; ok {
					me.Kind = KindHardlink
					me.LinkTarget = first
				} else {
					inoToPath[st.Ino] = rel
					me.Kind = KindFile
					f, ferr := rootFS.Open(rel)
					if ferr != nil {
						return ferr
					}
					h := sha256.New()
					_, cerr := io.Copy(h, f)
					_ = f.Close()
					if cerr != nil {
						return cerr
					}
					me.Chunks = []string{hex.EncodeToString(h.Sum(nil))}
				}
			}
			m[rel] = me
			return nil
		})
		return m, err
	}

	a, err := collect(dirA)
	if err != nil {
		return err
	}
	b, err := collect(dirB)
	if err != nil {
		return err
	}
	if len(a) != len(b) {
		return fmt.Errorf("entry count mismatch: src=%d dst=%d", len(a), len(b))
	}
	for k, ea := range a {
		eb, ok := b[k]
		if !ok {
			return fmt.Errorf("missing path in restored tree: %s", k)
		}
		if ea.Kind != eb.Kind || ea.Mode != eb.Mode || ea.Size != eb.Size ||
			ea.MtimeNs != eb.MtimeNs || ea.LinkTarget != eb.LinkTarget {
			return fmt.Errorf("metadata mismatch at %s: %+v vs %+v", k, ea, eb)
		}
		if os.Geteuid() == 0 && (ea.UID != eb.UID || ea.GID != eb.GID) {
			return fmt.Errorf("ownership mismatch at %s: (%d,%d) vs (%d,%d)", k, ea.UID, ea.GID, eb.UID, eb.GID)
		}
		if !bytes.Equal(mustJSON(ea.Chunks), mustJSON(eb.Chunks)) || !bytes.Equal(mustJSON(ea.Xattrs), mustJSON(eb.Xattrs)) {
			return fmt.Errorf("content/xattr mismatch at %s", k)
		}
	}
	return nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func buildTestFixtures(root string, isRoot bool) error {
	if err := os.MkdirAll(filepath.Join(root, "etc/cron.d"), 0o755); err != nil { // #nosec G301 -- fixture tests 0755 mode preservation
		return err
	}
	if err := os.MkdirAll(filepath.Join(root, "dir-λ/nested"), 0o755); err != nil { // #nosec G301 -- fixture tests 0755 mode preservation
		return err
	}

	// Regular + unicode files
	if err := os.WriteFile(filepath.Join(root, "etc/hosts"), []byte("127.0.0.1 localhost\n"), 0o644); err != nil { // #nosec G306 -- fixture tests 0644 mode preservation
		return err
	}
	if err := os.WriteFile(filepath.Join(root, "dir-λ/nested/café-résumé-日本語-🚀.txt"), []byte("unicode-data\n"), 0o640); err != nil { // #nosec G306 -- fixture tests 0640 mode preservation
		return err
	}
	if err := unix.Lsetxattr(filepath.Join(root, "dir-λ/nested/café-résumé-日本語-🚀.txt"), "user.strata.tag", []byte("utf8-xattr"), 0); err != nil {
		return err
	}

	// Hardlink pair
	hlSrc := filepath.Join(root, "etc/original.conf")
	if err := os.WriteFile(hlSrc, []byte("shared-inode-content\n"), 0o644); err != nil { // #nosec G306 -- fixture tests 0644 mode preservation
		return err
	}
	if err := os.Link(hlSrc, filepath.Join(root, "etc/linked.conf")); err != nil {
		return err
	}

	// Symlink (relative)
	if err := os.Symlink("original.conf", filepath.Join(root, "etc/symlink.conf")); err != nil {
		return err
	}

	// Sparse 64 MiB file (~8 KiB allocated)
	sf, err := os.OpenFile(filepath.Join(root, "var-sparse.img"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- local test sparse fixture under caller root
	if err != nil {
		return err
	}
	if _, err := sf.WriteAt([]byte("SPARSE_HEAD"), 0); err != nil {
		_ = sf.Close()
		return err
	}
	if _, err := sf.WriteAt([]byte("SPARSE_TAIL"), 32*1024*1024); err != nil {
		_ = sf.Close()
		return err
	}
	if err := sf.Truncate(64 * 1024 * 1024); err != nil {
		_ = sf.Close()
		return err
	}
	_ = sf.Close()

	// Compressible binary (~4 MiB repeated text/JSON pattern)
	var rep bytes.Buffer
	line := []byte(`{"event":"sandbox.started","owner":"u_demo","ok":true,"pad":"0123456789abcdef"}` + "\n")
	for rep.Len() < 4*1024*1024 {
		rep.Write(line)
	}
	if err := os.WriteFile(filepath.Join(root, "logs-sample.jsonl"), rep.Bytes(), 0o644); err != nil { // #nosec G306 -- fixture tests 0644 mode preservation
		return err
	}

	// Whiteout & opaque dir (root only)
	if isRoot {
		if err := syscall.Mknod(filepath.Join(root, "etc/.wh_issue.net"), syscall.S_IFCHR, 0); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(root, "etc/.wh_issue.net")); err != nil {
			return err
		}
		if err := syscall.Mknod(filepath.Join(root, "etc/issue.net"), syscall.S_IFCHR, 0); err != nil {
			return err
		}
		if err := unix.Lsetxattr(filepath.Join(root, "etc/cron.d"), "trusted.overlay.opaque", []byte("y"), 0); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(root, "etc/cron.d/marker"), []byte("opaque\n"), 0o644); err != nil { // #nosec G306 -- fixture file under opaque dir
			return err
		}
	}
	return nil
}

func buildOneGigTree(dir string, files int, fileSize int) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// Deterministic non-zero incompressible+structured 1 MiB base pattern varied per file
	block := make([]byte, 1024*1024)
	state := uint64(0x9e3779b97f4a7c15)
	for i := 0; i+8 <= len(block); i += 8 {
		state ^= state >> 12
		state ^= state << 25
		state ^= state >> 27
		binary.LittleEndian.PutUint64(block[i:i+8], state*0x2545F4914F6CDD1D)
	}
	for i := 0; i < files; i++ {
		p := filepath.Join(dir, fmt.Sprintf("pack-%03d.bin", i))
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- local generated 1 GiB test fixture under dir
		if err != nil {
			return err
		}
		var tag [16]byte
		binary.LittleEndian.PutUint64(tag[0:8], uint64(i))
		binary.LittleEndian.PutUint64(tag[8:16], bits.RotateLeft64(uint64(i)+1, 17))
		written := 0
		for written < fileSize {
			copy(block[0:16], tag[:])
			binary.LittleEndian.PutUint64(block[16:24], uint64(written))
			n, err := f.Write(block[:min(len(block), fileSize-written)])
			if err != nil {
				_ = f.Close()
				return err
			}
			written += n
		}
		_ = f.Close()
	}
	return nil
}

func main() {
	workRoot := flag.String("work-dir", "/var/lib/strata/spike-s010", "working directory for spike")
	flag.Parse()

	isRoot := os.Geteuid() == 0
	if err := os.RemoveAll(*workRoot); err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(*workRoot) }()

	master := make([]byte, 32)
	_, _ = rand.Read(master)
	keys, err := deriveKeys(master, "u_s010", "k1")
	if err != nil {
		panic(err)
	}

	bs, err := NewDiskBlobStore(filepath.Join(*workRoot, "blobs"))
	if err != nil {
		panic(err)
	}

	// Part 1: Fixture round-trip (including whiteout, opaque dir, xattr, hardlink, symlink, sparse, unicode)
	srcFixtures := filepath.Join(*workRoot, "src-fixtures")
	if err := buildTestFixtures(srcFixtures, isRoot); err != nil {
		panic(err)
	}
	manFix, _, sumFix, err := CreateCheckpoint(srcFixtures, "u_s010", 1, 0, keys, bs, nil)
	if err != nil {
		panic(err)
	}
	dstFixtures := filepath.Join(*workRoot, "dst-fixtures")
	if err := RestoreCheckpoint(manFix, dstFixtures, 0, isRoot, keys, bs); err != nil {
		panic(err)
	}
	if err := VerifyTreesEqual(srcFixtures, dstFixtures, isRoot); err != nil {
		panic(fmt.Errorf("fixture equality check failed: %w", err))
	}

	var stSrc, stDst syscall.Stat_t
	_ = syscall.Lstat(filepath.Join(srcFixtures, "var-sparse.img"), &stSrc)
	_ = syscall.Lstat(filepath.Join(dstFixtures, "var-sparse.img"), &stDst)

	fmt.Printf("## S010 Raw Measurements (%s)\n\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Printf("- Running as root (whiteout mknod + trusted.overlay.opaque): `%v`\n", isRoot)
	fmt.Printf("- FastCDC config: min=%d KiB, avg=%d KiB, max=%d KiB; cipher=XChaCha20-Poly1305; comp=zstd\n\n",
		defaultMinChunk/1024, defaultAvgChunk/1024, defaultMaxChunk/1024)
	fmt.Printf("### 1. Complex Feature Round-Trip Equality\n```text\n")
	fmt.Printf("entries=%d raw_bytes=%d uploaded_bytes=%d unique_blobs=%d elapsed=%s\n",
		len(manFix.Entries), sumFix.RawBytes, sumFix.UploadedBytes, sumFix.UniqueNewChunks, sumFix.Elapsed.Round(time.Millisecond))
	fmt.Printf("sparse_file size=%d src_alloc_bytes=%d dst_alloc_bytes=%d\n",
		stSrc.Size, stSrc.Blocks*512, stDst.Blocks*512)
	fmt.Printf("roundtrip_equality=PASS\n```\n\n")

	// Part 2: 1 GiB Tree Full + Incremental Checkpoint
	bs1g, err := NewDiskBlobStore(filepath.Join(*workRoot, "blobs-1g"))
	if err != nil {
		panic(err)
	}
	tree1g := filepath.Join(*workRoot, "tree-1g")
	// 64 files x 16 MiB = 1024 MiB (1 GiB)
	tGen := time.Now()
	if err := buildOneGigTree(tree1g, 64, 16*1024*1024); err != nil {
		panic(err)
	}
	genDur := time.Since(tGen)

	man1, idx1, sum1, err := CreateCheckpoint(tree1g, "u_s010", 1, 0, keys, bs1g, nil)
	if err != nil {
		panic(err)
	}
	storeBytes1, storeBlobs1, err := bs1g.TotalDiskBytes()
	if err != nil {
		panic(err)
	}

	// Mutate 4 KiB inside pack-017.bin + add 4 KiB new file
	targetMod := filepath.Join(tree1g, "pack-017.bin")
	mf, err := os.OpenFile(targetMod, os.O_WRONLY, 0o600) // #nosec G304 -- local generated 1 GiB spike fixture
	if err != nil {
		panic(err)
	}
	patch := bytes.Repeat([]byte("S010-DELTA-PATCH"), 256) // 4096 bytes
	if _, err := mf.WriteAt(patch, 2*1024*1024); err != nil {
		panic(err)
	}
	_ = mf.Close()
	if err := os.WriteFile(filepath.Join(tree1g, "small-added.txt"), []byte("new-4kb-marker\n"), 0o600); err != nil {
		panic(err)
	}

	man2, _, sum2, err := CreateCheckpoint(tree1g, "u_s010", 2, 0, keys, bs1g, idx1)
	if err != nil {
		panic(err)
	}
	storeBytes2, storeBlobs2, err := bs1g.TotalDiskBytes()
	if err != nil {
		panic(err)
	}

	// Verify restore of Checkpoint 2 matches mutated 1 GiB tree (sampled metadata + full tree equality check!)
	restore1g := filepath.Join(*workRoot, "restore-1g")
	if err := RestoreCheckpoint(man2, restore1g, 0, isRoot, keys, bs1g); err != nil {
		panic(err)
	}
	if err := VerifyTreesEqual(tree1g, restore1g, isRoot); err != nil {
		panic(fmt.Errorf("1 GiB incremental restore verify failed: %w", err))
	}
	_ = man1

	fmt.Printf("### 2. 1 GiB Tree Full vs Incremental Checkpoint (after 4 KiB mutation + 15 B new file)\n```text\n")
	fmt.Printf("tree_gen_elapsed=%s  files=64  size_bytes=%d (1024 MiB)\n", genDur.Round(time.Millisecond), sum1.RawBytes)
	fmt.Printf("ckpt1_full: raw=%d chunks=%d new_blobs=%d uploaded=%d store_total=%d (%d blobs) elapsed=%s throughput=%.1f MiB/s\n",
		sum1.RawBytes, sum1.ChunksTotal, sum1.UniqueNewChunks, sum1.UploadedBytes, storeBytes1, storeBlobs1,
		sum1.Elapsed.Round(time.Millisecond), float64(sum1.RawBytes)/(1024*1024)/sum1.Elapsed.Seconds())
	fmt.Printf("ckpt2_incr: skipped_via_index=%d/65 chunks_in_manifest=%d new_blobs=%d reused_chunks=%d uploaded=%d store_total=%d (%d blobs) elapsed=%s\n",
		sum2.SkippedViaIndex, sum2.ChunksTotal, sum2.UniqueNewChunks, sum2.ReusedChunks, sum2.UploadedBytes,
		storeBytes2, storeBlobs2, sum2.Elapsed.Round(time.Millisecond))
	fmt.Printf("ckpt2_restore_verify=PASS\n```\n")
}
