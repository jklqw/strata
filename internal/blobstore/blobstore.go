// Package blobstore provides opaque, owner-isolated content-addressed blob
// storage implementations (local filesystem and Appendix A.1 Hearth HTTP client).
package blobstore

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"

	"github.com/jklqw/strata/internal/keys"
)

const (
	// MaxBlobSizeBytes caps any single blob at 16 MiB (Appendix A.1).
	MaxBlobSizeBytes int64 = 16 * 1024 * 1024
	// MaxCheckBatch caps IDs per POST /v1/blobs:check call (Appendix A.1).
	MaxCheckBatch = 1000
	// BlobIDHexLen is the exact lowercase hex length of a 32-byte blob ID.
	BlobIDHexLen = 64
)

var (
	// ErrNotFound indicates the requested blob does not exist in the owner's namespace.
	ErrNotFound = errors.New("blobstore: blob not found")
	// ErrConflict indicates Put was called with different content for an existing blob ID.
	ErrConflict = errors.New("blobstore: blob conflict")
	// ErrTooLarge indicates the blob exceeds MaxBlobSizeBytes or declared size.
	ErrTooLarge = errors.New("blobstore: blob too large")
	// ErrQuotaExceeded indicates the remote blob store rejected Put due to quota (402/507).
	ErrQuotaExceeded = errors.New("blobstore: quota exceeded")
	// ErrRetryable marks transient failures safe to retry with backoff.
	ErrRetryable = errors.New("blobstore: retryable error")
	// ErrFatal marks non-retryable permanent failures.
	ErrFatal = errors.New("blobstore: fatal error")
	// ErrInvalidInput indicates invalid owner, blob ID, prefix, cursor, or size arguments.
	ErrInvalidInput = errors.New("blobstore: invalid input")
)

// BlobStore stores opaque encrypted blobs isolated by owner (§10.4, Appendix A.1).
type BlobStore interface {
	// Check returns the subset of ids that do not currently exist for owner.
	Check(ctx context.Context, owner string, ids []string) (missing []string, err error)
	// Put stores id for owner idempotently. Putting identical content succeeds;
	// putting different content or size for an existing id returns ErrConflict.
	Put(ctx context.Context, owner, id string, r io.Reader, size int64) error
	// Get streams the blob bytes for (owner, id) or returns ErrNotFound.
	Get(ctx context.Context, owner, id string) (io.ReadCloser, error)
	// Delete removes (owner, id) idempotently (deleting a missing blob returns nil).
	Delete(ctx context.Context, owner, id string) error
	// List returns sorted blob IDs for owner matching prefix after cursor, plus
	// next cursor ("" when exhausted).
	List(ctx context.Context, owner, prefix, cursor string) (ids []string, next string, err error)
	// Usage returns total stored blob bytes in owner's namespace.
	Usage(ctx context.Context, owner string) (bytes int64, err error)
}

// IsNotFound reports whether err classifies as a missing blob.
func IsNotFound(err error) bool { return errors.Is(err, ErrNotFound) }

// IsConflict reports whether err classifies as an existing-blob content conflict.
func IsConflict(err error) bool { return errors.Is(err, ErrConflict) }

// IsTooLarge reports whether err classifies as an oversized blob failure.
func IsTooLarge(err error) bool { return errors.Is(err, ErrTooLarge) }

// IsQuotaExceeded reports whether err classifies as a storage quota error.
func IsQuotaExceeded(err error) bool { return errors.Is(err, ErrQuotaExceeded) }

// IsRetryable reports whether err is transient and safe for bounded retry.
func IsRetryable(err error) bool { return errors.Is(err, ErrRetryable) }

// ValidateOwner validates an owner identifier for safe per-tenant namespacing.
func ValidateOwner(owner string) error {
	if err := keys.ValidateOwnerID(owner); err != nil {
		return fmt.Errorf("%w: %w: %w", ErrFatal, ErrInvalidInput, err)
	}
	return nil
}

// ValidateBlobID enforces a strict 64-character lowercase hex blob ID (<64hex>).
func ValidateBlobID(id string) error {
	if len(id) != BlobIDHexLen {
		return fmt.Errorf("%w: %w: blob id must be %d lowercase hex chars (got %d)", ErrFatal, ErrInvalidInput, BlobIDHexLen, len(id))
	}
	if !isLowerHex(id) {
		return fmt.Errorf("%w: %w: blob id must contain only lowercase hex [0-9a-f]", ErrFatal, ErrInvalidInput)
	}
	return nil
}

// ValidatePrefix validates a list prefix (0..64 lowercase hex characters).
func ValidatePrefix(prefix string) error {
	if len(prefix) > BlobIDHexLen {
		return fmt.Errorf("%w: %w: prefix exceeds %d chars", ErrFatal, ErrInvalidInput, BlobIDHexLen)
	}
	if !isLowerHex(prefix) {
		return fmt.Errorf("%w: %w: prefix must contain only lowercase hex [0-9a-f]", ErrFatal, ErrInvalidInput)
	}
	return nil
}

// ValidateCursor validates a pagination cursor (empty or a 64-char lowercase hex ID).
func ValidateCursor(cursor string) error {
	if cursor == "" {
		return nil
	}
	return ValidateBlobID(cursor)
}

// OwnerNamespace maps a validated owner ID into a collision-free,
// case-insensitive-FS-safe directory name using lowercase hex encoding.
func OwnerNamespace(owner string) (string, error) {
	if err := ValidateOwner(owner); err != nil {
		return "", err
	}
	return "owner-" + hex.EncodeToString([]byte(owner)), nil
}

// ShardRelPath returns the relative sharded path ab/cd/<id> for a validated blob ID.
func ShardRelPath(id string) string {
	return path.Join(id[0:2], id[2:4], id)
}

func isLowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
