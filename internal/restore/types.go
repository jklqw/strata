// Package restore implements verified, hostile-input-safe, atomic checkpoint
// restoration and cold-to-warm hydration for sandbox system diffs and home dirs.
package restore

import (
	"errors"
	"strings"

	"github.com/jklqw/strata/internal/manifest"
)

const (
	// JobKindRestore is the persistent jobs.Runner kind for checkpoint restore/hydrate.
	JobKindRestore = "checkpoint.restore"

	// PhasePrepare indicates restore run initialization and precondition checks.
	PhasePrepare = "prepare"
	// PhaseVerify indicates manifest decryption, rollback verification, and host validation.
	PhaseVerify = "verify"
	// PhaseMaterialize indicates chunk verification and rooted staging materialization.
	PhaseMaterialize = "materialize"
	// PhaseSwap indicates atomic RENAME_EXCHANGE swap has completed on disk.
	PhaseSwap = "swap"
	// PhaseCleanup indicates post-swap old tree removal, quota relabel, and watermark commit.
	PhaseCleanup = "cleanup"
	// PhaseCompleted indicates the restore finished cleanly.
	PhaseCompleted = "completed"
	// PhaseFailed indicates the restore aborted cleanly without altering live target data.
	PhaseFailed = "failed"
)

var (
	// ErrInvalidRequest indicates invalid restore request parameters.
	ErrInvalidRequest = errors.New("restore: invalid request")
	// ErrNotFound indicates the requested sandbox or checkpoint does not exist.
	ErrNotFound = errors.New("restore: not found")
	// ErrConflict indicates sandbox state mismatch (must be stopped/evicted) or idempotency conflict.
	ErrConflict = errors.New("restore: conflict")
	// ErrRollbackDetected indicates restoring an older or forked manifest without force=true.
	ErrRollbackDetected = errors.New("restore: rollback or fork blocked without force")
	// ErrCorrupt indicates AEAD authentication, HMAC verification, or manifest validation failure.
	// External messages intentionally omit which check or tenant secret failed.
	ErrCorrupt = errors.New("restore: checkpoint integrity verification failed")
	// ErrQuotaExceeded indicates the restored checkpoint exceeds sandbox disk limits.
	ErrQuotaExceeded = errors.New("restore: sandbox disk quota exceeded")
	// ErrUnavailable indicates restore dependencies (KeyProvider, BlobStore, OS) are unavailable.
	ErrUnavailable = errors.New("restore: service unavailable")
	// ErrUnsupportedOS indicates restore materialization requires Linux.
	ErrUnsupportedOS = errors.New("restore: restore requires Linux")
)

// Request configures POST /v1/sandboxes/{id}/checkpoints/{cid}:restore.
type Request struct {
	Force bool   `json:"force,omitempty"`
	Actor string `json:"actor,omitempty"`
}

// Normalize cleans optional request fields.
func (r *Request) Normalize() {
	r.Actor = strings.TrimSpace(r.Actor)
	if r.Actor == "" {
		r.Actor = "api"
	}
	if len(r.Actor) > 128 {
		r.Actor = r.Actor[:128]
	}
}

// Result summarizes a completed checkpoint restore job.
type Result struct {
	CheckpointID    string             `json:"checkpoint_id"`
	SandboxID       string             `json:"sandbox_id"`
	Scope           manifest.ScopeKind `json:"scope"`
	Seq             uint64             `json:"seq"`
	TreeSummaryHash string             `json:"tree_summary_hash"`
	EntriesRestored uint64             `json:"entries_restored"`
	BytesRestored   int64              `json:"bytes_restored"`
}
