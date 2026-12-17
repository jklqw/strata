package snapshot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jklqw/strata/internal/chunker"
	"github.com/jklqw/strata/internal/crypto"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/manifest"
)

// ConsistencyMode selects live best-effort vs cgroup-frozen metadata consistency.
type ConsistencyMode string

const (
	// ModeBestEffort reads live files with up to 3 mutation retries before marking volatile.
	ModeBestEffort ConsistencyMode = "live"
	// ModeConsistent freezes the sandbox cgroup during metadata traversal, always thaws
	// (including on panic/error), then reads data from live files with the retry rule.
	ModeConsistent ConsistencyMode = "consistent"

	defaultFreezeTimeout = 5 * time.Second
	defaultMaxTotalBytes = int64(128) * 1024 * 1024 * 1024
	maxVolatileRetries   = 3
)

var (
	// ErrInvalidConfig indicates invalid scanner options or request parameters.
	ErrInvalidConfig = errors.New("snapshot: invalid configuration")
	// ErrLimitExceeded indicates the scanned tree exceeded configured entry/depth/byte caps.
	ErrLimitExceeded = errors.New("snapshot: scan limit exceeded")
	// ErrUnsupportedOS indicates rooted openat2 scanning is only supported on Linux.
	ErrUnsupportedOS = errors.New("snapshot: scanner requires Linux")
)

// Freezer abstracts cgroup v2 freeze/thaw operations for consistent snapshots.
type Freezer interface {
	Freeze(ctx context.Context, sandboxID string) error
	Thaw(ctx context.Context, sandboxID string) error
}

// DataChunkHandler receives each sealed data chunk produced during scanning.
type DataChunkHandler func(ctx context.Context, chunkID string, sealedBlob []byte, codec chunker.CompressionCodec, plaintextLen int) error

// EntryHandler receives each scanned manifest entry in canonical sorted byte-path order.
type EntryHandler func(ctx context.Context, entry manifest.Entry) error

// AnomalyHandler records skipped unsafe filesystem objects (non-whiteout devices, FIFOs, sockets, bad UIDs).
type AnomalyHandler func(ctx context.Context, anomalyKind string, relPath []byte, detail string)

// ScanRequest configures one rooted scan of a sandbox's upper/ or home/ directory.
type ScanRequest struct {
	SandboxID              string
	OwnerID                string
	Kind                   manifest.ScopeKind
	SandboxDir             string
	TargetSubdir           string // defaults to "upper" (system) or "home" (home)
	UIDBase                uint32
	NamespaceSize          uint32
	Mode                   ConsistencyMode
	FreezeTimeout          time.Duration
	Freezer                Freezer
	ForceRehash            bool
	FullVerify             bool
	SkipSealing            bool
	SyncBeforeScan         bool
	Excludes               []string
	DisableDefaultExcludes bool
	MaxEntries             int
	MaxDepth               int
	MaxTotalBytes          int64
	MaxReadBPS             int64

	Chunker     *chunker.Chunker
	Compressor  *chunker.Compressor
	Sealer      *crypto.Sealer
	EncKey      keys.DerivedKey
	IDKey       keys.DerivedKey
	Index       *FileIndexStore
	Logger      *slog.Logger
	OnDataChunk DataChunkHandler
	OnEntry     EntryHandler
	OnAnomaly   AnomalyHandler
}

// ScanStats summarizes work performed during a snapshot scan.
type ScanStats struct {
	Entries       uint64
	Files         uint64
	IndexHits     uint64
	IndexMisses   uint64
	VolatileFiles uint64
	Anomalies     uint64
	TotalBytes    uint64
	ChunkedBytes  uint64
	IndexBatch    IndexBatch
}

func validateScanRequest(req *ScanRequest) ([]string, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: nil ScanRequest", ErrInvalidConfig)
	}
	if err := manifest.ValidateScopeKind(req.Kind); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if err := keys.ValidateOwnerID(req.OwnerID); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	if req.SandboxID == "" {
		return nil, fmt.Errorf("%w: sandbox_id is required", ErrInvalidConfig)
	}
	if req.SandboxDir == "" {
		return nil, fmt.Errorf("%w: sandbox_dir is required", ErrInvalidConfig)
	}
	if req.TargetSubdir == "" {
		if req.Kind == manifest.ScopeSystem {
			req.TargetSubdir = "upper"
		} else {
			req.TargetSubdir = "home"
		}
	}
	if req.Mode == "" {
		req.Mode = ModeBestEffort
	}
	switch req.Mode {
	case ModeBestEffort:
	case ModeConsistent:
		if req.Freezer == nil {
			return nil, fmt.Errorf("%w: consistent mode requires Freezer", ErrInvalidConfig)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported mode %q", ErrInvalidConfig, req.Mode)
	}
	if req.FreezeTimeout <= 0 {
		req.FreezeTimeout = defaultFreezeTimeout
	}
	req.NamespaceSize = manifest.NormalizeUsernsSize(req.NamespaceSize)
	if req.MaxEntries <= 0 {
		req.MaxEntries = manifest.MaxEntriesPerManifest
	}
	if req.MaxDepth <= 0 {
		req.MaxDepth = manifest.MaxPathDepth
	}
	if req.MaxTotalBytes <= 0 {
		req.MaxTotalBytes = defaultMaxTotalBytes
	}
	if req.Chunker == nil {
		return nil, fmt.Errorf("%w: chunker is required", ErrInvalidConfig)
	}
	if req.OnEntry == nil {
		return nil, fmt.Errorf("%w: OnEntry is required", ErrInvalidConfig)
	}
	if req.SkipSealing {
		if req.IDKey.Purpose != "" && req.IDKey.Purpose != keys.PurposeID {
			return nil, fmt.Errorf("%w: id key must have purpose %q", ErrInvalidConfig, keys.PurposeID)
		}
	} else {
		if req.Compressor == nil || req.Sealer == nil {
			return nil, fmt.Errorf("%w: chunker, compressor, and sealer are required", ErrInvalidConfig)
		}
		if req.EncKey.Purpose != keys.PurposeEnc {
			return nil, fmt.Errorf("%w: enc key must have purpose %q", ErrInvalidConfig, keys.PurposeEnc)
		}
		if req.IDKey.Purpose != keys.PurposeID {
			return nil, fmt.Errorf("%w: id key must have purpose %q", ErrInvalidConfig, keys.PurposeID)
		}
		if req.OnDataChunk == nil {
			return nil, fmt.Errorf("%w: OnDataChunk and OnEntry are required", ErrInvalidConfig)
		}
	}

	var patterns []string
	if req.Kind == manifest.ScopeSystem && !req.DisableDefaultExcludes {
		patterns = append(patterns, DefaultSystemExcludes...)
	}
	for _, pat := range req.Excludes {
		if err := ValidateExcludePattern(pat); err != nil {
			return nil, err
		}
		patterns = append(patterns, pat)
	}
	return patterns, nil
}
