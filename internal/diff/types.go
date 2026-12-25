package diff

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ChangeAdded indicates an entry present on the destination side that was not on the source side.
	ChangeAdded = "added"
	// ChangeModified indicates an entry whose content, size, symlink/hardlink target, or opaque state changed.
	ChangeModified = "modified"
	// ChangeDeleted indicates an entry present on the source side (or whited out in overlay upper) that is absent on destination.
	ChangeDeleted = "deleted"
	// ChangeTypeChanged indicates an entry whose filesystem node kind changed (e.g. file -> symlink or dir -> file).
	ChangeTypeChanged = "type_changed"
	// ChangeMetadata indicates same kind and content/target with changed mode, UID, GID, mtime, or xattrs.
	ChangeMetadata = "metadata"

	// RefBase refers to the sandbox's base image + enabled toolchain layers (or empty home base).
	RefBase = "base"
	// RefLatest refers to the sandbox's latest completed checkpoint of the requested scope.
	RefLatest = "latest"
	// RefNow refers to the sandbox's current live filesystem directory (upper/ or home/).
	RefNow = "now"
	// CheckpointPrefix prefixes explicit checkpoint ID references ("checkpoint:<id>").
	CheckpointPrefix = "checkpoint:"

	// DefaultPageLimit is applied when Limit is omitted on diff requests.
	DefaultPageLimit = 200
	// MaxPageLimit caps returned entries per diff page to keep HTTP responses bounded.
	MaxPageLimit = 2000
	// DefaultTopChanges is the default number of largest changes retained in Summary.TopChanges.
	DefaultTopChanges = 10
	// DefaultScanTimeout bounds a single streaming diff scan to prevent daemon starvation.
	DefaultScanTimeout = 30 * time.Second
)

var (
	// ErrInvalidRequest indicates malformed query filters, refs, limits, or invalid/tampered cursors.
	ErrInvalidRequest = errors.New("diff: invalid request")
	// ErrNotFound indicates the requested sandbox, checkpoint, or image does not exist.
	ErrNotFound = errors.New("diff: not found")
	// ErrConflict indicates sandbox state or checkpoint scope incompatible with the diff request.
	ErrConflict = errors.New("diff: conflict")
	// ErrUnavailable indicates required diff dependencies (e.g. key provider, blobstore) are unavailable.
	ErrUnavailable = errors.New("diff: service unavailable")
)

// Request configures one sandbox diff query.
type Request struct {
	Kind        string        `json:"kind,omitempty"`    // "system" (default) or "home"
	Against     string        `json:"against,omitempty"` // "base" (default), "latest", or "checkpoint:<id>"
	To          string        `json:"to,omitempty"`      // "now" (default), "latest", or "checkpoint:<id>"
	Prefix      string        `json:"prefix,omitempty"`  // relative path prefix filter
	Change      string        `json:"change,omitempty"`  // change kind filter
	Cursor      string        `json:"cursor,omitempty"`  // tamper-evident pagination cursor
	Limit       int           `json:"limit,omitempty"`   // max items per page; 0 returns summary only when HasLimit is true
	HasLimit    bool          `json:"has_limit,omitempty"`
	ForceRehash bool          `json:"force_rehash,omitempty"`
	Timeout     time.Duration `json:"timeout,omitempty"`
}

// EntryDiff describes a single path-level difference without exposing file contents.
//
// Path UTF-8 / raw-bytes rule:
//   - RawPathB64 is ALWAYS populated with standard base64 of the raw filesystem path bytes.
//   - Path is populated when the raw path bytes are valid UTF-8, and omitted when invalid UTF-8.
type EntryDiff struct {
	Path          string   `json:"path,omitempty"`
	RawPathB64    string   `json:"raw_path_b64"`
	Change        string   `json:"change"`
	FromKind      string   `json:"from_kind,omitempty"`
	ToKind        string   `json:"to_kind,omitempty"`
	FromSize      int64    `json:"from_size,omitempty"`
	ToSize        int64    `json:"to_size,omitempty"`
	BytesDelta    int64    `json:"bytes_delta,omitempty"`
	ChangedFields []string `json:"changed_fields,omitempty"`
}

// NewEntryDiff constructs an EntryDiff from raw path bytes, enforcing the lossless UTF-8/raw_path_b64 rule.
func NewEntryDiff(rawPath []byte, change string) EntryDiff {
	out := EntryDiff{
		RawPathB64: base64.StdEncoding.EncodeToString(rawPath),
		Change:     change,
	}
	if utf8.Valid(rawPath) {
		out.Path = string(rawPath)
	}
	return out
}

// Summary aggregates counts, byte totals, and the top-N largest changes in a single bounded pass.
type Summary struct {
	AddedCount        int64       `json:"added_count"`
	ModifiedCount     int64       `json:"modified_count"`
	DeletedCount      int64       `json:"deleted_count"`
	TypeChangedCount  int64       `json:"type_changed_count"`
	MetadataCount     int64       `json:"metadata_count"`
	TotalChanges      int64       `json:"total_changes"`
	AddedBytes        int64       `json:"added_bytes"`
	ModifiedFromBytes int64       `json:"modified_from_bytes"`
	ModifiedBytes     int64       `json:"modified_bytes"`
	DeletedBytes      int64       `json:"deleted_bytes"`
	TypeChangedBytes  int64       `json:"type_changed_bytes"`
	MetadataBytes     int64       `json:"metadata_bytes"`
	NetBytesDelta     int64       `json:"net_bytes_delta"`
	TopChanges        []EntryDiff `json:"top_changes"`
}

// Response is returned by GET /v1/sandboxes/{id}/diff and Service.Diff.
type Response struct {
	SandboxID           string      `json:"sandbox_id"`
	Kind                string      `json:"kind"`
	Against             string      `json:"against"`
	AgainstCheckpointID string      `json:"against_checkpoint_id,omitempty"`
	To                  string      `json:"to"`
	ToCheckpointID      string      `json:"to_checkpoint_id,omitempty"`
	Consistent          bool        `json:"consistent"`
	ConsistencyNote     string      `json:"consistency_note,omitempty"`
	IndexHits           uint64      `json:"index_hits"`
	IndexMisses         uint64      `json:"index_misses"`
	Truncated           bool        `json:"truncated,omitempty"`
	TruncatedReason     string      `json:"truncated_reason,omitempty"`
	Summary             Summary     `json:"summary"`
	Items               []EntryDiff `json:"items"`
	NextCursor          string      `json:"next_cursor,omitempty"`
}

// ValidateChangeKind checks if change is one of the allowed EntryDiff change types.
func ValidateChangeKind(change string) error {
	switch change {
	case ChangeAdded, ChangeModified, ChangeDeleted, ChangeTypeChanged, ChangeMetadata:
		return nil
	default:
		return fmt.Errorf("%w: unsupported change kind %q", ErrInvalidRequest, change)
	}
}

// NormalizeAndValidate normalizes defaults and rejects malformed diff requests.
func (r Request) NormalizeAndValidate() (Request, error) {
	out := r
	out.Kind = strings.ToLower(strings.TrimSpace(out.Kind))
	if out.Kind == "" {
		out.Kind = "system"
	}
	if out.Kind != "system" && out.Kind != "home" {
		return Request{}, fmt.Errorf("%w: invalid diff kind %q (expected system or home)", ErrInvalidRequest, out.Kind)
	}

	out.Against = strings.TrimSpace(out.Against)
	if out.Against == "" {
		out.Against = RefBase
	}
	if err := validateRef(out.Against, false); err != nil {
		return Request{}, fmt.Errorf("%w: invalid against %q: %w", ErrInvalidRequest, out.Against, err)
	}

	out.To = strings.TrimSpace(out.To)
	if out.To == "" {
		out.To = RefNow
	}
	if err := validateRef(out.To, true); err != nil {
		return Request{}, fmt.Errorf("%w: invalid to %q: %w", ErrInvalidRequest, out.To, err)
	}

	out.Prefix = strings.TrimPrefix(out.Prefix, "/")
	if strings.ContainsRune(out.Prefix, 0) {
		return Request{}, fmt.Errorf("%w: prefix contains NUL byte", ErrInvalidRequest)
	}

	out.Change = strings.ToLower(strings.TrimSpace(out.Change))
	if out.Change != "" {
		if err := ValidateChangeKind(out.Change); err != nil {
			return Request{}, err
		}
	}

	if !out.HasLimit {
		out.Limit = DefaultPageLimit
	} else {
		if out.Limit < 0 {
			return Request{}, fmt.Errorf("%w: limit must be non-negative", ErrInvalidRequest)
		}
		if out.Limit > MaxPageLimit {
			out.Limit = MaxPageLimit
		}
	}

	if out.Timeout <= 0 {
		out.Timeout = DefaultScanTimeout
	}
	return out, nil
}

func validateRef(ref string, allowNow bool) error {
	switch ref {
	case RefBase:
		if allowNow {
			return errors.New("to target cannot be base")
		}
		return nil
	case RefLatest:
		return nil
	case RefNow:
		if !allowNow {
			return errors.New("against target cannot be now")
		}
		return nil
	default:
		cid, ok := strings.CutPrefix(ref, CheckpointPrefix)
		if !ok || strings.TrimSpace(cid) == "" || strings.ContainsAny(cid, "/\\\x00") || strings.Contains(cid, "..") {
			return errors.New("expected base, latest, now (for to), or checkpoint:<id>")
		}
		return nil
	}
}
