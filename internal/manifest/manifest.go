// Package manifest implements Strata's streaming, encrypted, bounded-memory
// checkpoint file manifest format with lossless byte paths, sparse hole
// extents, hardlink DAG verification, xattr allow-listing (ADR-0014), and
// SQLite rollback/fork protection.
package manifest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
)

const (
	// StreamMagic identifies the binary streaming manifest chunk payload.
	StreamMagic = "STRM"
	// FormatVersion is the active manifest schema and stream version.
	FormatVersion uint32 = 2
	streamVersion uint8  = 2

	// MaxPathBytes caps a single relative path or symlink target in bytes.
	MaxPathBytes = 4096
	// MaxPathDepth caps the number of '/' path components per entry.
	MaxPathDepth = 128
	// MaxEntriesPerManifest caps total entries in one manifest.
	MaxEntriesPerManifest = 2_000_000
	// MaxXattrsPerEntry caps allow-listed extended attributes per entry.
	MaxXattrsPerEntry = 64
	// MaxXattrNameBytes caps an extended attribute name length.
	MaxXattrNameBytes = 255
	// MaxXattrValueBytes caps an extended attribute value length.
	MaxXattrValueBytes = 65536
	// MaxExtentsPerFile caps sparse extents on a single file entry.
	MaxExtentsPerFile = 65536
	// MaxChunksPerExtent caps CDC chunks within a single data extent.
	MaxChunksPerExtent = 65536
	// MaxTotalChunksPerFile caps total CDC chunks across all extents of one file.
	MaxTotalChunksPerFile = 262144
	// MaxManifestChunks caps the number of sealed manifest stream chunks in Root.
	MaxManifestChunks = 4096
	// DefaultUsernsSize is the default subordinate UID/GID namespace size per sandbox.
	DefaultUsernsSize uint32 = 65536
	// MaxContainerUID is the upper bound for unmapped UIDs/GIDs in a 65,536-ID userns.
	MaxContainerUID uint32 = DefaultUsernsSize - 1
	// MaxFileSizeBytes caps an individual regular file size (64 GiB).
	MaxFileSizeBytes int64 = 64 * 1024 * 1024 * 1024

	// DefaultManifestChunkTarget is the target uncompressed size per manifest chunk (1 MiB).
	DefaultManifestChunkTarget = 1024 * 1024
	// MaxManifestChunkPlaintext is the hard cap per manifest chunk plaintext (16 MiB).
	MaxManifestChunkPlaintext = crypto.DefaultMaxPlaintextSize
	// MaxRootBlobPlaintext caps the JSON Root record plaintext size (2 MiB).
	MaxRootBlobPlaintext = 2 * 1024 * 1024
)

var (
	// ErrInvalidManifest indicates malformed metadata, paths, extents, xattrs, or limits.
	ErrInvalidManifest = errors.New("manifest: invalid manifest")
	// ErrCorruptManifest indicates integrity, chunk count, entry count, or summary hash failure.
	ErrCorruptManifest = errors.New("manifest: corrupt manifest")
	// ErrEntryTooLarge indicates a single encoded entry exceeds MaxManifestChunkPlaintext.
	ErrEntryTooLarge = errors.New("manifest: single entry exceeds max chunk size")
	// ErrRollbackDetected indicates an attempt to accept a manifest seq older than persisted watermark.
	ErrRollbackDetected = errors.New("manifest: rollback to older sequence rejected")
	// ErrForkDetected indicates a conflicting manifest hash at an already accepted sequence.
	ErrForkDetected = errors.New("manifest: forked manifest hash at accepted sequence rejected")
)

// ScopeKind identifies whether a manifest captures System Diff (upper/) or Home (home/).
type ScopeKind string

const (
	// ScopeSystem captures the sandbox OverlayFS upper directory.
	ScopeSystem ScopeKind = "system"
	// ScopeHome captures the sandbox /home/<username> directory.
	ScopeHome ScopeKind = "home"
)

// ValidateScopeKind checks that k is either ScopeSystem or ScopeHome.
func ValidateScopeKind(k ScopeKind) error {
	switch k {
	case ScopeSystem, ScopeHome:
		return nil
	default:
		return fmt.Errorf("%w: unsupported scope kind %q", ErrInvalidManifest, k)
	}
}

// EntryKind classifies a filesystem entry stored in a manifest.
type EntryKind uint8

const (
	// KindFile is a regular file backed by contiguous hole/data extents.
	KindFile EntryKind = 1
	// KindDir is a directory (optionally marked Opaque for OverlayFS).
	KindDir EntryKind = 2
	// KindSymlink is a symbolic link storing raw target bytes verbatim.
	KindSymlink EntryKind = 3
	// KindHardlink references an earlier KindFile entry sharing the same inode.
	KindHardlink EntryKind = 4
	// KindWhiteout is an OverlayFS 0/0 character device whiteout (UID/GID ignored).
	KindWhiteout EntryKind = 5
)

// String returns the human-readable kind name.
func (k EntryKind) String() string {
	switch k {
	case KindFile:
		return "file"
	case KindDir:
		return "dir"
	case KindSymlink:
		return "symlink"
	case KindHardlink:
		return "hardlink"
	case KindWhiteout:
		return "whiteout"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(k))
	}
}

// ExtentKind distinguishes data extents from sparse file holes.
type ExtentKind uint8

const (
	// ExtentData represents a contiguous non-hole byte range backed by CDC chunks.
	ExtentData ExtentKind = 1
	// ExtentHole represents a sparse zero hole range tracked via SEEK_HOLE/SEEK_DATA.
	ExtentHole ExtentKind = 2
)

// ChunkRef references one encrypted, optionally compressed CDC chunk in BlobStore.
type ChunkRef struct {
	ChunkID      string
	PlaintextLen uint32
	Codec        chunker.CompressionCodec
}

// Extent represents a contiguous byte range [Offset, Offset+Length) of a KindFile.
type Extent struct {
	Kind   ExtentKind
	Offset int64
	Length int64
	Chunks []ChunkRef
}

// Xattr stores an allow-listed extended attribute with lossless raw value bytes.
type Xattr struct {
	Name  string
	Value []byte
}

// Entry represents a single normalized filesystem node in a checkpoint manifest.
// Path and LinkTarget are raw byte slices (never assumed valid UTF-8).
type Entry struct {
	Path       []byte
	Kind       EntryKind
	Mode       uint32
	UID        uint32
	GID        uint32
	Size       int64
	MtimeNs    int64
	Opaque     bool
	Volatile   bool
	LinkTarget []byte
	Xattrs     []Xattr
	Extents    []Extent
}

// StreamChunkRef identifies one sealed manifest stream chunk in BlobStore.
type StreamChunkRef struct {
	ChunkID      string                   `json:"chunk_id"`
	PlaintextLen uint32                   `json:"plaintext_len"`
	Codec        chunker.CompressionCodec `json:"codec"`
}

// CloneProvenance records the source checkpoint identity inside a cloned manifest Root (ADR-0016).
type CloneProvenance struct {
	SourceSandboxID      string `json:"source_sandbox_id"`
	SourceCheckpointID   string `json:"source_checkpoint_id"`
	SourceSeq            uint64 `json:"source_seq"`
	SourceManifestSHA256 string `json:"source_manifest_sha256"`
}

// Root is the small authenticated header record listing all manifest stream chunks
// and checkpoint integrity metadata.
type Root struct {
	Version            uint32           `json:"version"`
	SandboxID          string           `json:"sandbox_id"`
	OwnerID            string           `json:"owner_id"`
	Kind               ScopeKind        `json:"kind"`
	Seq                uint64           `json:"seq"`
	ParentManifestHash string           `json:"parent_manifest_hash,omitempty"`
	ClonedFrom         *CloneProvenance `json:"cloned_from,omitempty"`
	CreatedAt          time.Time        `json:"created_at"`
	TreeSummaryHash    string           `json:"tree_summary_hash"`
	BaseImageDigest    string           `json:"base_image_digest,omitempty"`
	Layers             []string         `json:"layers,omitempty"`
	PackageManifest    *PackageManifest `json:"package_manifest,omitempty"`
	EntryCount         uint64           `json:"entry_count"`
	TotalDataBytes     uint64           `json:"total_data_bytes"`
	Chunks             []StreamChunkRef `json:"chunks"`
}

// IsAllowlistedXattr reports whether an xattr name is permitted inside manifest
// Xattrs per ADR-0014 (`user.*`). `trusted.overlay.opaque` is normalized to
// Entry.Opaque on directories rather than stored in Xattrs.
func IsAllowlistedXattr(name string) bool {
	if len(name) == 0 || len(name) > MaxXattrNameBytes || strings.ContainsRune(name, 0) {
		return false
	}
	return strings.HasPrefix(name, "user.") && len(name) > len("user.")
}

// FilterScanXattrs applies ADR-0014 to raw host xattrs discovered during scanning.
// It keeps `user.*`, extracts `trusted.overlay.opaque == "y"` on directories as
// opaque=true, flags dropped `security.capability` for logging, and drops all others.
func FilterScanXattrs(kind EntryKind, raw map[string][]byte) (filtered []Xattr, opaque bool, droppedSecurityCap bool) {
	if len(raw) == 0 {
		return nil, false, false
	}
	names := make([]string, 0, len(raw))
	for k := range raw {
		names = append(names, k)
	}
	sort.Strings(names)

	for _, name := range names {
		val := raw[name]
		if name == "security.capability" {
			droppedSecurityCap = true
			continue
		}
		if name == "trusted.overlay.opaque" {
			if kind == KindDir && string(val) == "y" {
				opaque = true
			}
			continue
		}
		if IsAllowlistedXattr(name) && len(val) <= MaxXattrValueBytes {
			cp := make([]byte, len(val))
			copy(cp, val)
			filtered = append(filtered, Xattr{Name: name, Value: cp})
			if len(filtered) >= MaxXattrsPerEntry {
				break
			}
		}
	}
	return filtered, opaque, droppedSecurityCap
}

// ValidateRelPathBytes checks that p is a canonical relative byte path with no
// leading/trailing slash, no NUL bytes, no "." or ".." components, and bounded length/depth.
func ValidateRelPathBytes(p []byte) error {
	if len(p) == 0 || len(p) > MaxPathBytes {
		return fmt.Errorf("%w: path length %d outside [1, %d]", ErrInvalidManifest, len(p), MaxPathBytes)
	}
	if p[0] == '/' || p[len(p)-1] == '/' {
		return fmt.Errorf("%w: path must be relative without leading or trailing slash", ErrInvalidManifest)
	}
	if bytes.IndexByte(p, 0) >= 0 {
		return fmt.Errorf("%w: path contains NUL byte", ErrInvalidManifest)
	}

	depth := 1
	start := 0
	for i := 0; i <= len(p); i++ {
		if i < len(p) && p[i] != '/' {
			continue
		}
		seg := p[start:i]
		if len(seg) == 0 {
			return fmt.Errorf("%w: path contains empty component", ErrInvalidManifest)
		}
		if len(seg) == 1 && seg[0] == '.' {
			return fmt.Errorf("%w: path contains '.' component", ErrInvalidManifest)
		}
		if len(seg) == 2 && seg[0] == '.' && seg[1] == '.' {
			return fmt.Errorf("%w: path contains '..' component", ErrInvalidManifest)
		}
		if i < len(p) {
			depth++
			if depth > MaxPathDepth {
				return fmt.Errorf("%w: path depth exceeds %d", ErrInvalidManifest, MaxPathDepth)
			}
		}
		start = i + 1
	}
	return nil
}

// NormalizeUsernsSize returns namespaceSize when > 0, or DefaultUsernsSize (65536).
func NormalizeUsernsSize(namespaceSize uint32) uint32 {
	if namespaceSize == 0 {
		return DefaultUsernsSize
	}
	return namespaceSize
}

// ValidateNamespaceIDs enforces uid < namespaceSize and gid < namespaceSize.
func ValidateNamespaceIDs(uid, gid, namespaceSize uint32) error {
	ns := NormalizeUsernsSize(namespaceSize)
	if uid >= ns || gid >= ns {
		return fmt.Errorf("%w: unmapped uid/gid (%d:%d) outside userns size %d", ErrInvalidManifest, uid, gid, ns)
	}
	return nil
}

// MapHostIDs safely maps unmapped container IDs into host subordinate IDs using checked
// uint64 arithmetic, rejecting out-of-namespace IDs, uint32 wrap-around, and (uid_t)-1.
func MapHostIDs(uidBase, uid, gid, namespaceSize uint32) (int, int, error) {
	if err := ValidateNamespaceIDs(uid, gid, namespaceSize); err != nil {
		return 0, 0, err
	}
	if uidBase == 0 {
		return int(uid), int(gid), nil
	}
	hUID := uint64(uidBase) + uint64(uid)
	hGID := uint64(uidBase) + uint64(gid)
	// Reject >= MaxUint32 both to prevent uint32 wrap-around and Linux chown's (uid_t)-1 no-op sentinel.
	if hUID >= math.MaxUint32 || hGID >= math.MaxUint32 || hUID > uint64(math.MaxInt) || hGID > uint64(math.MaxInt) {
		return 0, 0, fmt.Errorf("%w: mapped host uid/gid (%d:%d) overflows uint32 range", ErrInvalidManifest, hUID, hGID)
	}
	return int(hUID), int(hGID), nil
}

// SanitizeModeForIDs preserves setuid/setgid/sticky bits (0o7000) ONLY for entries whose unmapped
// UID and GID are strictly inside the sandbox user namespace (< namespaceSize). Out-of-range IDs
// are always rejected hard by validation, and this provides defense-in-depth mode stripping.
func SanitizeModeForIDs(mode, uid, gid, namespaceSize uint32) uint32 {
	m := mode & 0o7777
	if ValidateNamespaceIDs(uid, gid, namespaceSize) != nil {
		return m & 0o0777
	}
	return m
}

// ValidateEntry validates every field, invariant, and safety cap of an Entry against DefaultUsernsSize.
func ValidateEntry(e *Entry) error {
	return ValidateEntryWithNamespace(e, DefaultUsernsSize)
}

// ValidateEntryWithNamespace validates an Entry enforcing UID/GID < namespaceSize.
func ValidateEntryWithNamespace(e *Entry, namespaceSize uint32) error {
	if e == nil {
		return fmt.Errorf("%w: nil entry", ErrInvalidManifest)
	}
	if err := ValidateRelPathBytes(e.Path); err != nil {
		return err
	}
	if e.Mode&^uint32(0o7777) != 0 {
		return fmt.Errorf("%w: mode %#o contains non-permission bits", ErrInvalidManifest, e.Mode)
	}
	if err := ValidateNamespaceIDs(e.UID, e.GID, namespaceSize); err != nil {
		return err
	}
	if e.Size < 0 || e.Size > MaxFileSizeBytes {
		return fmt.Errorf("%w: invalid size %d", ErrInvalidManifest, e.Size)
	}
	if len(e.Xattrs) > MaxXattrsPerEntry {
		return fmt.Errorf("%w: xattr count %d exceeds %d", ErrInvalidManifest, len(e.Xattrs), MaxXattrsPerEntry)
	}
	for i, xa := range e.Xattrs {
		if !IsAllowlistedXattr(xa.Name) {
			return fmt.Errorf("%w: disallowed xattr %q", ErrInvalidManifest, xa.Name)
		}
		if len(xa.Value) > MaxXattrValueBytes {
			return fmt.Errorf("%w: xattr %q value size %d exceeds %d", ErrInvalidManifest, xa.Name, len(xa.Value), MaxXattrValueBytes)
		}
		if i > 0 && e.Xattrs[i-1].Name >= xa.Name {
			return fmt.Errorf("%w: xattrs must be strictly sorted without duplicates (%q)", ErrInvalidManifest, xa.Name)
		}
	}

	switch e.Kind {
	case KindWhiteout:
		if e.UID != 0 || e.GID != 0 {
			return fmt.Errorf("%w: whiteout must store uid/gid 0:0 (got %d:%d)", ErrInvalidManifest, e.UID, e.GID)
		}
		if e.Size != 0 || e.Opaque || len(e.LinkTarget) != 0 || len(e.Xattrs) != 0 || len(e.Extents) != 0 {
			return fmt.Errorf("%w: whiteout must not carry size, opaque, target, xattrs, or extents", ErrInvalidManifest)
		}
	case KindDir:
		if e.Size != 0 || len(e.LinkTarget) != 0 || len(e.Extents) != 0 {
			return fmt.Errorf("%w: dir must not carry size, target, or extents", ErrInvalidManifest)
		}
	case KindSymlink:
		if e.Size != 0 || e.Opaque || len(e.Extents) != 0 {
			return fmt.Errorf("%w: symlink must not carry size, opaque, or extents", ErrInvalidManifest)
		}
		if len(e.LinkTarget) == 0 || len(e.LinkTarget) > MaxPathBytes || bytes.IndexByte(e.LinkTarget, 0) >= 0 {
			return fmt.Errorf("%w: invalid symlink target", ErrInvalidManifest)
		}
	case KindHardlink:
		if e.Size != 0 || e.Opaque || len(e.Extents) != 0 {
			return fmt.Errorf("%w: hardlink must not carry size, opaque, or extents", ErrInvalidManifest)
		}
		if err := ValidateRelPathBytes(e.LinkTarget); err != nil {
			return fmt.Errorf("%w: invalid hardlink target: %w", ErrInvalidManifest, err)
		}
		if bytes.Compare(e.LinkTarget, e.Path) >= 0 {
			return fmt.Errorf("%w: hardlink target must precede link path in canonical order", ErrInvalidManifest)
		}
	case KindFile:
		if e.Opaque || len(e.LinkTarget) != 0 {
			return fmt.Errorf("%w: file must not carry opaque or link target", ErrInvalidManifest)
		}
		if err := validateFileExtents(e.Size, e.Extents); err != nil {
			return err
		}
	default:
		return fmt.Errorf("%w: unknown entry kind %d", ErrInvalidManifest, e.Kind)
	}
	return nil
}

func validateFileExtents(fileSize int64, extents []Extent) error {
	if fileSize == 0 {
		if len(extents) != 0 {
			return fmt.Errorf("%w: zero-byte file must have 0 extents", ErrInvalidManifest)
		}
		return nil
	}
	if len(extents) == 0 || len(extents) > MaxExtentsPerFile {
		return fmt.Errorf("%w: file extent count %d outside [1, %d]", ErrInvalidManifest, len(extents), MaxExtentsPerFile)
	}

	var expectedOffset int64
	totalChunks := 0
	for i, ext := range extents {
		if ext.Offset != expectedOffset {
			return fmt.Errorf("%w: extent %d offset %d != expected %d", ErrInvalidManifest, i, ext.Offset, expectedOffset)
		}
		if ext.Length <= 0 || ext.Offset+ext.Length > fileSize {
			return fmt.Errorf("%w: extent %d length %d out of bounds for size %d", ErrInvalidManifest, i, ext.Length, fileSize)
		}
		switch ext.Kind {
		case ExtentHole:
			if len(ext.Chunks) != 0 {
				return fmt.Errorf("%w: hole extent %d must not carry chunks", ErrInvalidManifest, i)
			}
		case ExtentData:
			if len(ext.Chunks) == 0 || len(ext.Chunks) > MaxChunksPerExtent {
				return fmt.Errorf("%w: data extent %d chunk count %d outside [1, %d]", ErrInvalidManifest, i, len(ext.Chunks), MaxChunksPerExtent)
			}
			totalChunks += len(ext.Chunks)
			if totalChunks > MaxTotalChunksPerFile {
				return fmt.Errorf("%w: file chunk count %d exceeds %d", ErrInvalidManifest, totalChunks, MaxTotalChunksPerFile)
			}
			var chunkSum int64
			for j, ch := range ext.Chunks {
				if err := blobstore.ValidateBlobID(ch.ChunkID); err != nil {
					return fmt.Errorf("%w: extent %d chunk %d invalid id: %w", ErrInvalidManifest, i, j, err)
				}
				if ch.PlaintextLen == 0 || int(ch.PlaintextLen) > chunker.MaxAllowedChunkSize {
					return fmt.Errorf("%w: extent %d chunk %d invalid len %d", ErrInvalidManifest, i, j, ch.PlaintextLen)
				}
				if ch.Codec != chunker.CodecNone && ch.Codec != chunker.CodecZstd {
					return fmt.Errorf("%w: extent %d chunk %d invalid codec %d", ErrInvalidManifest, i, j, ch.Codec)
				}
				chunkSum += int64(ch.PlaintextLen)
			}
			if chunkSum != ext.Length {
				return fmt.Errorf("%w: data extent %d chunk sum %d != extent length %d", ErrInvalidManifest, i, chunkSum, ext.Length)
			}
		default:
			return fmt.Errorf("%w: unknown extent kind %d", ErrInvalidManifest, ext.Kind)
		}
		expectedOffset += ext.Length
	}
	if expectedOffset != fileSize {
		return fmt.Errorf("%w: extents cover %d bytes != file size %d", ErrInvalidManifest, expectedOffset, fileSize)
	}
	return nil
}

// WriterConfig configures a streaming manifest Writer.
type WriterConfig struct {
	SandboxID          string
	OwnerID            string
	Kind               ScopeKind
	Seq                uint64
	ParentManifestHash string
	ClonedFrom         *CloneProvenance
	CreatedAt          time.Time
	BaseImageDigest    string
	Layers             []string
	PackageManifest    *PackageManifest
	ChunkTargetSize    int
	Sealer             *crypto.Sealer
	Compressor         *chunker.Compressor
	ManifestKey        keys.DerivedKey
	IDKey              keys.DerivedKey
	EmitChunk          func(ctx context.Context, chunkID string, sealedBlob []byte, codec chunker.CompressionCodec, plaintextLen int) error
}

// Writer streams validated filesystem entries into bounded, encrypted manifest chunks
// and produces a sealed Root record without buffering all entries in memory.
type Writer struct {
	cfg            WriterConfig
	targetSize     int
	emitChunk      func(ctx context.Context, chunkID string, sealedBlob []byte, codec chunker.CompressionCodec, plaintextLen int) error
	curBuf         bytes.Buffer
	entryScratch   bytes.Buffer
	treeHasher     hash.Hash
	prevPath       []byte
	hasPrev        bool
	seenFiles      map[uint64]struct{}
	chunks         []StreamChunkRef
	entryCount     uint64
	totalDataBytes uint64
	closed         bool
}

// NewWriter validates cfg and initializes a streaming manifest Writer.
func NewWriter(cfg WriterConfig) (*Writer, error) {
	if err := validateIDToken(cfg.SandboxID); err != nil {
		return nil, fmt.Errorf("%w: invalid sandbox_id: %w", ErrInvalidManifest, err)
	}
	if err := keys.ValidateOwnerID(cfg.OwnerID); err != nil {
		return nil, fmt.Errorf("%w: invalid owner_id: %w", ErrInvalidManifest, err)
	}
	if err := ValidateScopeKind(cfg.Kind); err != nil {
		return nil, err
	}
	if cfg.Seq == 0 {
		return nil, fmt.Errorf("%w: seq must be >= 1", ErrInvalidManifest)
	}
	if cfg.ParentManifestHash != "" {
		if err := blobstore.ValidateBlobID(cfg.ParentManifestHash); err != nil {
			return nil, fmt.Errorf("%w: invalid parent_manifest_hash: %w", ErrInvalidManifest, err)
		}
	}
	if cfg.Kind == ScopeSystem && strings.TrimSpace(cfg.BaseImageDigest) == "" {
		return nil, fmt.Errorf("%w: system manifest requires base_image_digest", ErrInvalidManifest)
	}
	if err := ValidatePackageManifest(cfg.PackageManifest); err != nil {
		return nil, err
	}
	if cfg.Sealer == nil || cfg.Compressor == nil || cfg.EmitChunk == nil {
		return nil, fmt.Errorf("%w: sealer, compressor, and EmitChunk are required", ErrInvalidManifest)
	}
	if cfg.ManifestKey.Purpose != keys.PurposeManifest {
		return nil, fmt.Errorf("%w: manifest key must have purpose %q", ErrInvalidManifest, keys.PurposeManifest)
	}
	if cfg.IDKey.Purpose != keys.PurposeID {
		return nil, fmt.Errorf("%w: id key must have purpose %q", ErrInvalidManifest, keys.PurposeID)
	}
	if cfg.CreatedAt.IsZero() {
		cfg.CreatedAt = time.Now().UTC()
	} else {
		cfg.CreatedAt = cfg.CreatedAt.UTC()
	}
	target := cfg.ChunkTargetSize
	if target == 0 {
		target = DefaultManifestChunkTarget
	}
	if target < 4096 || target > MaxManifestChunkPlaintext {
		return nil, fmt.Errorf("%w: chunk target %d outside [4096, %d]", ErrInvalidManifest, target, MaxManifestChunkPlaintext)
	}

	th := sha256.New()
	th.Write([]byte("strata/v2/tree-summary\x00"))

	w := &Writer{
		cfg:        cfg,
		targetSize: target,
		emitChunk:  cfg.EmitChunk,
		treeHasher: th,
		seenFiles:  make(map[uint64]struct{}),
	}
	if err := writePreamble(&w.curBuf, cfg.SandboxID, cfg.OwnerID, cfg.Kind, cfg.Seq); err != nil {
		return nil, err
	}
	return w, nil
}

// WriteEntry validates and appends e to the manifest stream in strict path order.
func (w *Writer) WriteEntry(ctx context.Context, e Entry) error {
	if w.closed {
		return fmt.Errorf("%w: writer already finalized", ErrInvalidManifest)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if w.entryCount >= MaxEntriesPerManifest {
		return fmt.Errorf("%w: entry count exceeds %d", ErrInvalidManifest, MaxEntriesPerManifest)
	}
	if err := ValidateEntry(&e); err != nil {
		return err
	}
	if w.hasPrev && bytes.Compare(w.prevPath, e.Path) >= 0 {
		return fmt.Errorf("%w: entries must be strictly sorted by path bytes", ErrInvalidManifest)
	}
	if e.Kind == KindHardlink {
		if _, ok := w.seenFiles[pathKeyHash(e.LinkTarget)]; !ok {
			return fmt.Errorf("%w: hardlink target does not reference an earlier regular file", ErrInvalidManifest)
		}
	}

	w.entryScratch.Reset()
	if err := encodeEntry(&w.entryScratch, &e); err != nil {
		return err
	}
	if w.entryScratch.Len() > MaxManifestChunkPlaintext {
		return fmt.Errorf("%w: %d > %d", ErrEntryTooLarge, w.entryScratch.Len(), MaxManifestChunkPlaintext)
	}

	if w.curBuf.Len() > 0 && w.curBuf.Len()+w.entryScratch.Len() > w.targetSize {
		if err := w.flushChunk(ctx); err != nil {
			return err
		}
	}
	if w.curBuf.Len()+w.entryScratch.Len() > MaxManifestChunkPlaintext {
		return fmt.Errorf("%w: chunk overflow", ErrEntryTooLarge)
	}

	w.curBuf.Write(w.entryScratch.Bytes())
	// Feed normalized canonical bytes (without Volatile bit) into TreeSummaryHash.
	feedNormalizedEntryToHash(w.treeHasher, w.entryScratch.Bytes())

	w.prevPath = append(w.prevPath[:0], e.Path...)
	w.hasPrev = true
	w.entryCount++
	if e.Kind == KindFile {
		w.seenFiles[pathKeyHash(e.Path)] = struct{}{}
		w.totalDataBytes += uint64(e.Size) //nolint:gosec // Size >= 0 validated above
	}
	return nil
}

// Finalize flushes any remaining stream chunk and returns the sealed Root record,
// sealed Root blob bytes, Root blob ID, and Root plaintext SHA-256 hex digest.
func (w *Writer) Finalize(ctx context.Context) (Root, []byte, string, string, error) {
	if w.closed {
		return Root{}, nil, "", "", fmt.Errorf("%w: writer already finalized", ErrInvalidManifest)
	}
	if err := ctx.Err(); err != nil {
		return Root{}, nil, "", "", err
	}
	w.closed = true

	if w.curBuf.Len() > 0 || len(w.chunks) == 0 {
		if err := w.flushChunk(ctx); err != nil {
			return Root{}, nil, "", "", err
		}
	}

	layersCopy := make([]string, len(w.cfg.Layers))
	copy(layersCopy, w.cfg.Layers)

	var clonedFrom *CloneProvenance
	if w.cfg.ClonedFrom != nil {
		cp := *w.cfg.ClonedFrom
		clonedFrom = &cp
	}

	root := Root{
		Version:            FormatVersion,
		SandboxID:          w.cfg.SandboxID,
		OwnerID:            w.cfg.OwnerID,
		Kind:               w.cfg.Kind,
		Seq:                w.cfg.Seq,
		ParentManifestHash: w.cfg.ParentManifestHash,
		ClonedFrom:         clonedFrom,
		CreatedAt:          w.cfg.CreatedAt,
		TreeSummaryHash:    hex.EncodeToString(w.treeHasher.Sum(nil)),
		BaseImageDigest:    w.cfg.BaseImageDigest,
		Layers:             layersCopy,
		PackageManifest:    w.cfg.PackageManifest,
		EntryCount:         w.entryCount,
		TotalDataBytes:     w.totalDataBytes,
		Chunks:             w.chunks,
	}

	rootJSON, err := json.Marshal(root)
	if err != nil {
		return Root{}, nil, "", "", fmt.Errorf("manifest: marshal root: %w", err)
	}
	if len(rootJSON) > MaxRootBlobPlaintext {
		return Root{}, nil, "", "", fmt.Errorf("%w: root record %d bytes exceeds %d", ErrInvalidManifest, len(rootJSON), MaxRootBlobPlaintext)
	}

	rootSum := sha256.Sum256(rootJSON)
	rootSHA256 := hex.EncodeToString(rootSum[:])

	rootBlobID, err := crypto.ComputeChunkID(w.cfg.IDKey, rootJSON)
	if err != nil {
		return Root{}, nil, "", "", err
	}
	sealedRoot, err := w.cfg.Sealer.Seal(w.cfg.OwnerID, rootBlobID, w.cfg.ManifestKey, rootJSON)
	if err != nil {
		return Root{}, nil, "", "", err
	}
	return root, sealedRoot, rootBlobID, rootSHA256, nil
}

func (w *Writer) flushChunk(ctx context.Context) error {
	if len(w.chunks) >= MaxManifestChunks {
		return fmt.Errorf("%w: manifest chunk count exceeds %d", ErrInvalidManifest, MaxManifestChunks)
	}
	plain := w.curBuf.Bytes()
	chunkID, err := crypto.ComputeChunkID(w.cfg.IDKey, plain)
	if err != nil {
		return err
	}
	payload, codec, err := w.cfg.Compressor.Compress(plain)
	if err != nil {
		return err
	}
	sealed, err := w.cfg.Sealer.Seal(w.cfg.OwnerID, chunkID, w.cfg.ManifestKey, payload)
	if err != nil {
		return err
	}
	if err := w.emitChunk(ctx, chunkID, sealed, codec, len(plain)); err != nil {
		return err
	}
	w.chunks = append(w.chunks, StreamChunkRef{
		ChunkID:      chunkID,
		PlaintextLen: uint32(len(plain)), //nolint:gosec // bounded <= MaxManifestChunkPlaintext (16 MiB)
		Codec:        codec,
	})
	w.curBuf.Reset()
	return nil
}

// OpenRoot decrypts and strictly validates a sealed Root manifest blob against the
// expected (ownerID, sandboxID, kind, rootBlobID) and optional expectedSHA256.
func OpenRoot(
	sealer *crypto.Sealer,
	manifestKey keys.DerivedKey,
	ownerID, sandboxID string,
	kind ScopeKind,
	rootBlobID, expectedSHA256 string,
	sealedRoot []byte,
) (Root, string, error) {
	if sealer == nil {
		return Root{}, "", fmt.Errorf("%w: sealer is required", ErrInvalidManifest)
	}
	if manifestKey.Purpose != keys.PurposeManifest {
		return Root{}, "", fmt.Errorf("%w: manifest key must have purpose %q", ErrInvalidManifest, keys.PurposeManifest)
	}
	if err := keys.ValidateOwnerID(ownerID); err != nil {
		return Root{}, "", fmt.Errorf("%w: %w", ErrInvalidManifest, err)
	}
	if err := validateIDToken(sandboxID); err != nil {
		return Root{}, "", fmt.Errorf("%w: %w", ErrInvalidManifest, err)
	}
	if err := ValidateScopeKind(kind); err != nil {
		return Root{}, "", err
	}
	if err := blobstore.ValidateBlobID(rootBlobID); err != nil {
		return Root{}, "", fmt.Errorf("%w: invalid root blob id: %w", ErrInvalidManifest, err)
	}

	plain, err := sealer.Open(ownerID, rootBlobID, manifestKey, sealedRoot)
	if err != nil {
		return Root{}, "", fmt.Errorf("%w: %w", ErrCorruptManifest, err)
	}
	if len(plain) > MaxRootBlobPlaintext {
		return Root{}, "", fmt.Errorf("%w: root record exceeds %d bytes", ErrCorruptManifest, MaxRootBlobPlaintext)
	}

	sum := sha256.Sum256(plain)
	actualSHA256 := hex.EncodeToString(sum[:])
	if expectedSHA256 != "" && subtle.ConstantTimeCompare([]byte(actualSHA256), []byte(expectedSHA256)) != 1 {
		return Root{}, "", fmt.Errorf("%w: root sha256 mismatch", ErrCorruptManifest)
	}

	var root Root
	if err := json.Unmarshal(plain, &root); err != nil {
		return Root{}, "", fmt.Errorf("%w: malformed root JSON: %w", ErrCorruptManifest, err)
	}
	if err := validateRoot(&root, ownerID, sandboxID, kind); err != nil {
		return Root{}, "", err
	}
	return root, actualSHA256, nil
}

func validateRoot(root *Root, ownerID, sandboxID string, kind ScopeKind) error {
	if root.Version != FormatVersion {
		return fmt.Errorf("%w: unsupported manifest version %d", ErrInvalidManifest, root.Version)
	}
	if root.OwnerID != ownerID {
		return fmt.Errorf("%w: owner_id mismatch (%q != %q)", ErrCorruptManifest, root.OwnerID, ownerID)
	}
	if root.SandboxID != sandboxID {
		return fmt.Errorf("%w: sandbox_id mismatch (%q != %q)", ErrCorruptManifest, root.SandboxID, sandboxID)
	}
	if root.Kind != kind {
		return fmt.Errorf("%w: kind mismatch (%q != %q)", ErrCorruptManifest, root.Kind, kind)
	}
	if root.Seq == 0 {
		return fmt.Errorf("%w: seq must be >= 1", ErrInvalidManifest)
	}
	if root.ParentManifestHash != "" {
		if err := blobstore.ValidateBlobID(root.ParentManifestHash); err != nil {
			return fmt.Errorf("%w: invalid parent_manifest_hash: %w", ErrInvalidManifest, err)
		}
	}
	if root.ClonedFrom != nil {
		if err := validateIDToken(root.ClonedFrom.SourceSandboxID); err != nil {
			return fmt.Errorf("%w: invalid cloned_from.source_sandbox_id: %w", ErrInvalidManifest, err)
		}
		if err := validateIDToken(root.ClonedFrom.SourceCheckpointID); err != nil {
			return fmt.Errorf("%w: invalid cloned_from.source_checkpoint_id: %w", ErrInvalidManifest, err)
		}
		if root.ClonedFrom.SourceSeq == 0 {
			return fmt.Errorf("%w: cloned_from.source_seq must be >= 1", ErrInvalidManifest)
		}
		if err := blobstore.ValidateBlobID(root.ClonedFrom.SourceManifestSHA256); err != nil {
			return fmt.Errorf("%w: invalid cloned_from.source_manifest_sha256: %w", ErrInvalidManifest, err)
		}
	}
	if err := blobstore.ValidateBlobID(root.TreeSummaryHash); err != nil {
		return fmt.Errorf("%w: invalid tree_summary_hash: %w", ErrInvalidManifest, err)
	}
	if root.Kind == ScopeSystem && strings.TrimSpace(root.BaseImageDigest) == "" {
		return fmt.Errorf("%w: system manifest missing base_image_digest", ErrInvalidManifest)
	}
	if err := ValidatePackageManifest(root.PackageManifest); err != nil {
		return err
	}
	if root.EntryCount > MaxEntriesPerManifest {
		return fmt.Errorf("%w: entry_count %d exceeds %d", ErrInvalidManifest, root.EntryCount, MaxEntriesPerManifest)
	}
	if len(root.Chunks) == 0 || len(root.Chunks) > MaxManifestChunks {
		return fmt.Errorf("%w: chunk count %d outside [1, %d]", ErrInvalidManifest, len(root.Chunks), MaxManifestChunks)
	}
	for i, ch := range root.Chunks {
		if err := blobstore.ValidateBlobID(ch.ChunkID); err != nil {
			return fmt.Errorf("%w: chunk %d id: %w", ErrInvalidManifest, i, err)
		}
		if ch.PlaintextLen == 0 || int(ch.PlaintextLen) > MaxManifestChunkPlaintext {
			return fmt.Errorf("%w: chunk %d plaintext_len %d invalid", ErrInvalidManifest, i, ch.PlaintextLen)
		}
		if ch.Codec != chunker.CodecNone && ch.Codec != chunker.CodecZstd {
			return fmt.Errorf("%w: chunk %d invalid codec %d", ErrInvalidManifest, i, ch.Codec)
		}
	}
	return nil
}

// ReadEntries streams and strictly validates every entry across root.Chunks with
// bounded memory, verifying chunk AEADs, stream preamble, strict path ordering,
// hardlink DAG, entry counts, byte totals, and TreeSummaryHash.
func ReadEntries(
	ctx context.Context,
	root Root,
	sealer *crypto.Sealer,
	manifestKey keys.DerivedKey,
	fetchChunk func(ctx context.Context, chunkID string) ([]byte, error),
	onEntry func(Entry) error,
) error {
	return ReadEntriesInNamespace(ctx, root, sealer, manifestKey, DefaultUsernsSize, fetchChunk, onEntry)
}

// ReadEntriesInNamespace behaves like ReadEntries while enforcing uid/gid < namespaceSize.
func ReadEntriesInNamespace(
	ctx context.Context,
	root Root,
	sealer *crypto.Sealer,
	manifestKey keys.DerivedKey,
	namespaceSize uint32,
	fetchChunk func(ctx context.Context, chunkID string) ([]byte, error),
	onEntry func(Entry) error,
) error {
	nsSize := NormalizeUsernsSize(namespaceSize)
	if err := ctx.Err(); err != nil {
		return err
	}
	if sealer == nil || fetchChunk == nil || onEntry == nil {
		return fmt.Errorf("%w: sealer, fetchChunk, and onEntry are required", ErrInvalidManifest)
	}
	if manifestKey.Purpose != keys.PurposeManifest {
		return fmt.Errorf("%w: manifest key must have purpose %q", ErrInvalidManifest, keys.PurposeManifest)
	}
	if err := validateRoot(&root, root.OwnerID, root.SandboxID, root.Kind); err != nil {
		return err
	}

	th := sha256.New()
	th.Write([]byte("strata/v2/tree-summary\x00"))

	var (
		prevPath       []byte
		hasPrev        bool
		entryCount     uint64
		totalDataBytes uint64
		seenFiles      = make(map[uint64]struct{})
		canonBuf       bytes.Buffer
	)

	for idx, ref := range root.Chunks {
		if err := ctx.Err(); err != nil {
			return err
		}
		sealed, err := fetchChunk(ctx, ref.ChunkID)
		if err != nil {
			return err
		}
		compressed, err := sealer.Open(root.OwnerID, ref.ChunkID, manifestKey, sealed)
		if err != nil {
			return fmt.Errorf("%w: chunk %d auth failed: %w", ErrCorruptManifest, idx, err)
		}
		plain, err := chunker.Decompress(ref.Codec, compressed, int(ref.PlaintextLen))
		if err != nil {
			return fmt.Errorf("%w: chunk %d decompress failed: %w", ErrCorruptManifest, idx, err)
		}
		if len(plain) != int(ref.PlaintextLen) {
			return fmt.Errorf("%w: chunk %d plaintext len %d != expected %d", ErrCorruptManifest, idx, len(plain), ref.PlaintextLen)
		}

		r := bytes.NewReader(plain)
		if idx == 0 {
			if err := readAndVerifyPreamble(r, &root); err != nil {
				return err
			}
		}

		for r.Len() > 0 {
			if entryCount >= root.EntryCount {
				return fmt.Errorf("%w: stream contains more entries than root entry_count %d", ErrCorruptManifest, root.EntryCount)
			}
			entry, err := decodeEntry(r)
			if err != nil {
				return err
			}
			if err := ValidateEntryWithNamespace(&entry, nsSize); err != nil {
				return err
			}
			if hasPrev && bytes.Compare(prevPath, entry.Path) >= 0 {
				return fmt.Errorf("%w: out-of-order or duplicate entry path", ErrInvalidManifest)
			}
			if entry.Kind == KindHardlink {
				if _, ok := seenFiles[pathKeyHash(entry.LinkTarget)]; !ok {
					return fmt.Errorf("%w: hardlink target missing or not a prior regular file", ErrInvalidManifest)
				}
			}

			canonBuf.Reset()
			if err := encodeEntry(&canonBuf, &entry); err != nil {
				return err
			}
			feedNormalizedEntryToHash(th, canonBuf.Bytes())

			prevPath = append(prevPath[:0], entry.Path...)
			hasPrev = true
			entryCount++
			if entry.Kind == KindFile {
				seenFiles[pathKeyHash(entry.Path)] = struct{}{}
				totalDataBytes += uint64(entry.Size) //nolint:gosec // Size >= 0 validated above
			}
			if err := onEntry(entry); err != nil {
				return err
			}
		}
	}

	if entryCount != root.EntryCount {
		return fmt.Errorf("%w: decoded %d entries != root entry_count %d", ErrCorruptManifest, entryCount, root.EntryCount)
	}
	if totalDataBytes != root.TotalDataBytes {
		return fmt.Errorf("%w: decoded data bytes %d != root total_data_bytes %d", ErrCorruptManifest, totalDataBytes, root.TotalDataBytes)
	}
	gotHash := hex.EncodeToString(th.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(gotHash), []byte(root.TreeSummaryHash)) != 1 {
		return fmt.Errorf("%w: tree summary hash mismatch", ErrCorruptManifest)
	}
	return nil
}

// ComputeTreeSummaryHash computes the deterministic SHA-256 summary hash over a
// slice of validated entries (primarily for tests and restore verification).
func ComputeTreeSummaryHash(entries []Entry) (string, error) {
	th := sha256.New()
	th.Write([]byte("strata/v2/tree-summary\x00"))
	var buf bytes.Buffer
	var prev []byte
	for i := range entries {
		if err := ValidateEntry(&entries[i]); err != nil {
			return "", err
		}
		if i > 0 && bytes.Compare(prev, entries[i].Path) >= 0 {
			return "", fmt.Errorf("%w: entries must be strictly sorted", ErrInvalidManifest)
		}
		buf.Reset()
		if err := encodeEntry(&buf, &entries[i]); err != nil {
			return "", err
		}
		feedNormalizedEntryToHash(th, buf.Bytes())
		prev = entries[i].Path
	}
	return hex.EncodeToString(th.Sum(nil)), nil
}

func writePreamble(w *bytes.Buffer, sandboxID, ownerID string, kind ScopeKind, seq uint64) error {
	w.WriteString(StreamMagic)
	w.WriteByte(streamVersion)
	if len(sandboxID) > 255 || len(ownerID) > 255 || len(kind) > 255 {
		return fmt.Errorf("%w: preamble identifier too long", ErrInvalidManifest)
	}
	w.WriteByte(byte(len(sandboxID))) //nolint:gosec // len <= 255 checked above
	w.WriteString(sandboxID)
	w.WriteByte(byte(len(ownerID))) //nolint:gosec // len <= 255 checked above
	w.WriteString(ownerID)
	w.WriteByte(byte(len(kind))) //nolint:gosec // len <= 255 checked above
	w.WriteString(string(kind))
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	w.Write(seqBuf[:])
	return nil
}

func readAndVerifyPreamble(r *bytes.Reader, root *Root) error {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return fmt.Errorf("%w: truncated stream preamble: %w", ErrCorruptManifest, err)
	}
	if string(hdr[:4]) != StreamMagic || hdr[4] != streamVersion {
		return fmt.Errorf("%w: bad stream preamble magic/version", ErrCorruptManifest)
	}
	readStr := func() (string, error) {
		n, err := r.ReadByte()
		if err != nil {
			return "", fmt.Errorf("%w: truncated preamble field: %w", ErrCorruptManifest, err)
		}
		if int(n) > r.Len() {
			return "", fmt.Errorf("%w: preamble field exceeds buffer", ErrCorruptManifest)
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(r, b); err != nil {
			return "", fmt.Errorf("%w: read preamble field: %w", ErrCorruptManifest, err)
		}
		return string(b), nil
	}
	sbID, err := readStr()
	if err != nil {
		return err
	}
	owID, err := readStr()
	if err != nil {
		return err
	}
	kStr, err := readStr()
	if err != nil {
		return err
	}
	var seqBuf [8]byte
	if _, err := io.ReadFull(r, seqBuf[:]); err != nil {
		return fmt.Errorf("%w: truncated preamble seq: %w", ErrCorruptManifest, err)
	}
	seq := binary.BigEndian.Uint64(seqBuf[:])
	if sbID != root.SandboxID || owID != root.OwnerID || ScopeKind(kStr) != root.Kind || seq != root.Seq {
		return fmt.Errorf("%w: stream preamble does not match root metadata", ErrCorruptManifest)
	}
	return nil
}

func encodeEntry(w *bytes.Buffer, e *Entry) error {
	w.WriteByte(byte(e.Kind))
	var flags byte
	if e.Opaque {
		flags |= 1 << 0
	}
	if e.Volatile {
		flags |= 1 << 1
	}
	w.WriteByte(flags)

	var fix [28]byte
	binary.BigEndian.PutUint32(fix[0:4], e.Mode)
	binary.BigEndian.PutUint32(fix[4:8], e.UID)
	binary.BigEndian.PutUint32(fix[8:12], e.GID)
	binary.BigEndian.PutUint64(fix[12:20], uint64(e.Size))    //nolint:gosec // Size >= 0 validated
	binary.BigEndian.PutUint64(fix[20:28], uint64(e.MtimeNs)) //nolint:gosec // bit-exact int64 encoding
	w.Write(fix[:])

	var len2 [2]byte
	binary.BigEndian.PutUint16(len2[:], uint16(len(e.Path))) //nolint:gosec // <= MaxPathBytes (4096)
	w.Write(len2[:])
	w.Write(e.Path)

	binary.BigEndian.PutUint16(len2[:], uint16(len(e.LinkTarget))) //nolint:gosec // <= MaxPathBytes (4096)
	w.Write(len2[:])
	w.Write(e.LinkTarget)

	binary.BigEndian.PutUint16(len2[:], uint16(len(e.Xattrs))) //nolint:gosec // <= MaxXattrsPerEntry (64)
	w.Write(len2[:])
	var len4 [4]byte
	for _, xa := range e.Xattrs {
		binary.BigEndian.PutUint16(len2[:], uint16(len(xa.Name))) //nolint:gosec // <= 255
		w.Write(len2[:])
		w.WriteString(xa.Name)
		binary.BigEndian.PutUint32(len4[:], uint32(len(xa.Value))) //nolint:gosec // <= 65536
		w.Write(len4[:])
		w.Write(xa.Value)
	}

	binary.BigEndian.PutUint32(len4[:], uint32(len(e.Extents))) //nolint:gosec // <= MaxExtentsPerFile
	w.Write(len4[:])
	var extHdr [21]byte
	for _, ext := range e.Extents {
		extHdr[0] = byte(ext.Kind)
		binary.BigEndian.PutUint64(extHdr[1:9], uint64(ext.Offset))        //nolint:gosec // >= 0
		binary.BigEndian.PutUint64(extHdr[9:17], uint64(ext.Length))       //nolint:gosec // > 0
		binary.BigEndian.PutUint32(extHdr[17:21], uint32(len(ext.Chunks))) //nolint:gosec // <= MaxChunksPerExtent
		w.Write(extHdr[:])

		for _, ch := range ext.Chunks {
			rawID, err := hex.DecodeString(ch.ChunkID)
			if err != nil || len(rawID) != 32 {
				return fmt.Errorf("%w: invalid chunk id %q", ErrInvalidManifest, ch.ChunkID)
			}
			w.Write(rawID)
			binary.BigEndian.PutUint32(len4[:], ch.PlaintextLen)
			w.Write(len4[:])
			w.WriteByte(byte(ch.Codec))
		}
	}
	return nil
}

func decodeEntry(r *bytes.Reader) (Entry, error) {
	var head [30]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return Entry{}, fmt.Errorf("%w: truncated entry header: %w", ErrCorruptManifest, err)
	}
	kind := EntryKind(head[0])
	flags := head[1]
	if flags&^0x03 != 0 {
		return Entry{}, fmt.Errorf("%w: unknown entry flags %#x", ErrInvalidManifest, flags)
	}

	sizeU := binary.BigEndian.Uint64(head[14:22])
	if sizeU > uint64(MaxFileSizeBytes) {
		return Entry{}, fmt.Errorf("%w: file size exceeds limit", ErrInvalidManifest)
	}

	readBytesBounded := func(n int) ([]byte, error) {
		if n < 0 || n > r.Len() {
			return nil, fmt.Errorf("%w: field length %d exceeds remaining chunk bytes %d", ErrCorruptManifest, n, r.Len())
		}
		if n == 0 {
			return nil, nil
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, fmt.Errorf("%w: truncated entry bytes: %w", ErrCorruptManifest, err)
		}
		return buf, nil
	}

	readUint16 := func() (int, error) {
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, fmt.Errorf("%w: truncated uint16: %w", ErrCorruptManifest, err)
		}
		return int(binary.BigEndian.Uint16(b[:])), nil
	}
	readUint32 := func() (uint32, error) {
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, fmt.Errorf("%w: truncated uint32: %w", ErrCorruptManifest, err)
		}
		return binary.BigEndian.Uint32(b[:]), nil
	}

	pathLen, err := readUint16()
	if err != nil {
		return Entry{}, err
	}
	if pathLen == 0 || pathLen > MaxPathBytes {
		return Entry{}, fmt.Errorf("%w: path length %d outside [1, %d]", ErrInvalidManifest, pathLen, MaxPathBytes)
	}
	pathBytes, err := readBytesBounded(pathLen)
	if err != nil {
		return Entry{}, err
	}

	targetLen, err := readUint16()
	if err != nil {
		return Entry{}, err
	}
	if targetLen > MaxPathBytes {
		return Entry{}, fmt.Errorf("%w: link target length %d exceeds %d", ErrInvalidManifest, targetLen, MaxPathBytes)
	}
	targetBytes, err := readBytesBounded(targetLen)
	if err != nil {
		return Entry{}, err
	}

	xattrCount, err := readUint16()
	if err != nil {
		return Entry{}, err
	}
	if xattrCount > MaxXattrsPerEntry {
		return Entry{}, fmt.Errorf("%w: xattr count %d exceeds %d", ErrInvalidManifest, xattrCount, MaxXattrsPerEntry)
	}
	var xattrs []Xattr
	if xattrCount > 0 {
		xattrs = make([]Xattr, 0, min(xattrCount, 16))
		for range xattrCount {
			nLen, err := readUint16()
			if err != nil {
				return Entry{}, err
			}
			if nLen == 0 || nLen > MaxXattrNameBytes {
				return Entry{}, fmt.Errorf("%w: xattr name len %d outside [1, %d]", ErrInvalidManifest, nLen, MaxXattrNameBytes)
			}
			nBytes, err := readBytesBounded(nLen)
			if err != nil {
				return Entry{}, err
			}
			vLen, err := readUint32()
			if err != nil {
				return Entry{}, err
			}
			if vLen > MaxXattrValueBytes {
				return Entry{}, fmt.Errorf("%w: xattr val len %d exceeds %d", ErrInvalidManifest, vLen, MaxXattrValueBytes)
			}
			vBytes, err := readBytesBounded(int(vLen))
			if err != nil {
				return Entry{}, err
			}
			xattrs = append(xattrs, Xattr{Name: string(nBytes), Value: vBytes})
		}
	}

	extentCount, err := readUint32()
	if err != nil {
		return Entry{}, err
	}
	if extentCount > MaxExtentsPerFile {
		return Entry{}, fmt.Errorf("%w: extent count %d exceeds %d", ErrInvalidManifest, extentCount, MaxExtentsPerFile)
	}
	var extents []Extent
	if extentCount > 0 {
		extents = make([]Extent, 0, min(int(extentCount), 16))
		var extHdr [21]byte
		var chunkRec [37]byte
		for range extentCount {
			if _, err := io.ReadFull(r, extHdr[:]); err != nil {
				return Entry{}, fmt.Errorf("%w: truncated extent header: %w", ErrCorruptManifest, err)
			}
			offU := binary.BigEndian.Uint64(extHdr[1:9])
			lenU := binary.BigEndian.Uint64(extHdr[9:17])
			if offU > uint64(MaxFileSizeBytes) || lenU > uint64(MaxFileSizeBytes) {
				return Entry{}, fmt.Errorf("%w: extent bounds overflow", ErrInvalidManifest)
			}
			cCount := binary.BigEndian.Uint32(extHdr[17:21])
			if cCount > MaxChunksPerExtent {
				return Entry{}, fmt.Errorf("%w: chunk count %d exceeds %d", ErrInvalidManifest, cCount, MaxChunksPerExtent)
			}
			if int(cCount)*37 > r.Len() {
				return Entry{}, fmt.Errorf("%w: chunk count %d exceeds remaining buffer", ErrCorruptManifest, cCount)
			}
			var chunks []ChunkRef
			if cCount > 0 {
				chunks = make([]ChunkRef, 0, min(int(cCount), 64))
				for range cCount {
					if _, err := io.ReadFull(r, chunkRec[:]); err != nil {
						return Entry{}, fmt.Errorf("%w: truncated chunk ref: %w", ErrCorruptManifest, err)
					}
					chunks = append(chunks, ChunkRef{
						ChunkID:      hex.EncodeToString(chunkRec[:32]),
						PlaintextLen: binary.BigEndian.Uint32(chunkRec[32:36]),
						Codec:        chunker.CompressionCodec(chunkRec[36]),
					})
				}
			}
			extents = append(extents, Extent{
				Kind:   ExtentKind(extHdr[0]),
				Offset: int64(offU),
				Length: int64(lenU),
				Chunks: chunks,
			})
		}
	}

	return Entry{
		Path:       pathBytes,
		Kind:       kind,
		Mode:       binary.BigEndian.Uint32(head[2:6]),
		UID:        binary.BigEndian.Uint32(head[6:10]),
		GID:        binary.BigEndian.Uint32(head[10:14]),
		Size:       int64(sizeU),
		MtimeNs:    int64(binary.BigEndian.Uint64(head[22:30])), //nolint:gosec // bit-exact int64 round-trip
		Opaque:     (flags & (1 << 0)) != 0,
		Volatile:   (flags & (1 << 1)) != 0,
		LinkTarget: targetBytes,
		Xattrs:     xattrs,
		Extents:    extents,
	}, nil
}

func feedNormalizedEntryToHash(h hash.Hash, encoded []byte) {
	if len(encoded) < 2 {
		h.Write(encoded)
		return
	}
	// Strip the Volatile diagnostic flag (bit 1) from flags byte [1] so live
	// scan retry flags never alter deterministic tree equality.
	var first2 [2]byte
	first2[0] = encoded[0]
	first2[1] = encoded[1] &^ (1 << 1)
	h.Write(first2[:])
	h.Write(encoded[2:])
}

func pathKeyHash(p []byte) uint64 {
	sum := sha256.Sum256(p)
	return binary.BigEndian.Uint64(sum[:8])
}

func validateIDToken(id string) error {
	if len(id) == 0 || len(id) > 128 || strings.Contains(id, "..") {
		return fmt.Errorf("%w: invalid identifier %q", ErrInvalidManifest, id)
	}
	for i := range len(id) {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !ok {
			return fmt.Errorf("%w: disallowed identifier char in %q", ErrInvalidManifest, id)
		}
	}
	return nil
}
