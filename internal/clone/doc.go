// Package clone implements same-owner sandbox cloning from committed checkpoints
// by re-sealing only manifest streams while reusing existing encrypted data chunks (ADR-0016, S061).
package clone

import "errors"

var (
	// ErrInvalidRequest indicates malformed clone parameters, invalid name, or immutable username violation.
	ErrInvalidRequest = errors.New("clone: invalid request")
	// ErrNotFound indicates the source sandbox or requested checkpoint does not exist.
	ErrNotFound = errors.New("clone: source sandbox or checkpoint not found")
	// ErrConflict indicates sandbox name collision, idempotency payload mismatch, or invalid source state.
	ErrConflict = errors.New("clone: conflict")
	// ErrCrossOwnerClone indicates an unsupported attempt to clone into a different owner namespace.
	ErrCrossOwnerClone = errors.New("clone: cross-owner clone is not supported in v0.1")
	// ErrCapacityExceeded indicates host sandbox/memory/disk admission limits reject the clone.
	ErrCapacityExceeded = errors.New("clone: host capacity exceeded")
	// ErrCheckpointMissing indicates one or more source checkpoint chunks are absent or corrupt in BlobStore.
	ErrCheckpointMissing = errors.New("clone: source checkpoint chunks missing or corrupt")
)
