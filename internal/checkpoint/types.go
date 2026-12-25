// Package checkpoint orchestrates resumable, two-phase-committed sandbox
// checkpoints (system diff and home) into an encrypted, deduplicated BlobStore.
package checkpoint

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/manifest"
	"github.com/jklqw/strata/internal/snapshot"
)

const (
	// JobKindCreate is the persistent jobs.Runner kind for checkpoint creation.
	JobKindCreate = "checkpoint.create"

	// ScopeBoth captures both system diff and home as separate manifests.
	ScopeBoth = "both"

	// KindManual indicates an operator/API-triggered checkpoint.
	KindManual = "manual"
	// KindAuto indicates an automated lifecycle/idle checkpoint.
	KindAuto = "auto"

	// PhaseScan indicates the rooted filesystem scan phase in checkpoint_runs.
	PhaseScan = "scan"
	// PhaseUpload indicates chunk deduplication and encrypted upload in checkpoint_runs.
	PhaseUpload = "upload"
	// PhaseManifestUpload indicates manifest chunk encryption and upload in checkpoint_runs.
	PhaseManifestUpload = "manifest_upload"
	// PhaseCommit indicates two-phase SQLite commit in checkpoint_runs.
	PhaseCommit = "commit"
	// PhaseCompleted indicates the checkpoint job committed durably.
	PhaseCompleted = "completed"
	// PhaseFailed indicates the checkpoint run aborted before commit.
	PhaseFailed = "failed"
	// PhaseDeleteMarked indicates a checkpoint row was marked deleting before final cleanup.
	PhaseDeleteMarked = "delete_marked"
)

var (
	// ErrInvalidRequest indicates invalid checkpoint request parameters.
	ErrInvalidRequest = errors.New("checkpoint: invalid request")
	// ErrNotFound indicates the requested checkpoint or sandbox does not exist.
	ErrNotFound = errors.New("checkpoint: not found")
	// ErrConflict indicates sandbox state or idempotency key payload mismatch.
	ErrConflict = errors.New("checkpoint: conflict")
	// ErrQuotaExceeded indicates the BlobStore rejected uploads due to storage quota.
	ErrQuotaExceeded = errors.New("checkpoint: blobstore quota exceeded")
	// ErrUnavailable indicates checkpoint dependencies (e.g. key provider) are unavailable.
	ErrUnavailable = errors.New("checkpoint: service unavailable")
)

// Checkpoint describes a committed, durable checkpoint record in SQLite.
type Checkpoint struct {
	ID                 string                    `json:"id"`
	SandboxID          string                    `json:"sandbox_id"`
	OwnerID            string                    `json:"owner_id"`
	Seq                uint64                    `json:"seq"`
	Scope              manifest.ScopeKind        `json:"scope"`
	Kind               string                    `json:"kind"`
	Label              string                    `json:"label,omitempty"`
	Pinned             bool                      `json:"pinned"`
	ExpiresAt          *time.Time                `json:"expires_at,omitempty"`
	ManifestBlobID     string                    `json:"manifest_blob_id"`
	ManifestSHA256     string                    `json:"manifest_sha256"`
	ParentManifestHash string                    `json:"parent_manifest_hash,omitempty"`
	TreeSummaryHash    string                    `json:"tree_summary_hash"`
	BaseImageDigest    string                    `json:"base_image_digest,omitempty"`
	EntryCount         uint64                    `json:"entry_count"`
	BytesRaw           int64                     `json:"bytes_raw"`
	BytesStored        int64                     `json:"bytes_stored"`
	Status             string                    `json:"status"`
	PackageManifest    *manifest.PackageManifest `json:"package_manifest,omitempty"`
	CreatedAt          time.Time                 `json:"created_at"`
	CompletedAt        *time.Time                `json:"completed_at,omitempty"`
}

// CreateRequest defines inputs for creating a checkpoint job.
type CreateRequest struct {
	Scope       string                   `json:"scope,omitempty"`
	Mode        snapshot.ConsistencyMode `json:"mode,omitempty"`
	Kind        string                   `json:"kind,omitempty"`
	Label       string                   `json:"label,omitempty"`
	ForceRehash bool                     `json:"force_rehash,omitempty"`
	FullVerify  bool                     `json:"full_verify,omitempty"`
	Excludes    []string                 `json:"excludes,omitempty"`
}

// CreateResult is persisted into jobs.result_json upon completion.
type CreateResult struct {
	Checkpoints    []Checkpoint `json:"checkpoints"`
	ChunksUploaded int64        `json:"chunks_uploaded"`
	ChunksDeduped  int64        `json:"chunks_deduped"`
	BytesUploaded  int64        `json:"bytes_uploaded"`
}

// DeleteOptions configures checkpoint deletion behavior and audit metadata.
type DeleteOptions struct {
	Force  bool
	Actor  string
	Reason string
}

// DeleteResult describes DELETE /v1/sandboxes/{id}/checkpoints/{cid} output.
type DeleteResult struct {
	Deleted      bool   `json:"deleted"`
	CheckpointID string `json:"checkpoint_id"`
}

// LabelRequest defines the body for POST /v1/sandboxes/{id}/checkpoints/{cid}:label.
type LabelRequest struct {
	Label string `json:"label"`
}

// PruneResult summarizes a retention prune pass on a sandbox.
type PruneResult struct {
	PrunedIDs     []string `json:"pruned_ids"`
	KeptCount     int      `json:"kept_count"`
	BlockedScopes []string `json:"blocked_scopes,omitempty"`
}

// ValidateLabel validates and trims an optional checkpoint label.
func ValidateLabel(raw string) (string, error) {
	label := strings.TrimSpace(raw)
	if len(label) > 64 {
		return "", fmt.Errorf("%w: label exceeds 64 chars", ErrInvalidRequest)
	}
	for i := range len(label) {
		c := label[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return "", fmt.Errorf("%w: label contains invalid character", ErrInvalidRequest)
		}
	}
	return label, nil
}

// NormalizeAndValidate normalizes defaults and validates req.
func (r *CreateRequest) NormalizeAndValidate() ([]manifest.ScopeKind, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil request", ErrInvalidRequest)
	}
	scope := strings.TrimSpace(r.Scope)
	if scope == "" {
		scope = ScopeBoth
	}
	r.Scope = scope

	var scopes []manifest.ScopeKind
	switch scope {
	case string(manifest.ScopeSystem):
		scopes = []manifest.ScopeKind{manifest.ScopeSystem}
	case string(manifest.ScopeHome):
		scopes = []manifest.ScopeKind{manifest.ScopeHome}
	case ScopeBoth:
		scopes = []manifest.ScopeKind{manifest.ScopeSystem, manifest.ScopeHome}
	default:
		return nil, fmt.Errorf("%w: scope must be system, home, or both (got %q)", ErrInvalidRequest, scope)
	}

	if r.Mode == "" {
		r.Mode = snapshot.ModeBestEffort
	}
	if r.Mode != snapshot.ModeBestEffort && r.Mode != snapshot.ModeConsistent {
		return nil, fmt.Errorf("%w: mode must be live or consistent (got %q)", ErrInvalidRequest, r.Mode)
	}

	if r.Kind == "" {
		r.Kind = KindManual
	}
	if r.Kind != KindManual && r.Kind != KindAuto {
		return nil, fmt.Errorf("%w: kind must be manual or auto (got %q)", ErrInvalidRequest, r.Kind)
	}

	lbl, err := ValidateLabel(r.Label)
	if err != nil {
		return nil, err
	}
	r.Label = lbl

	for _, pat := range r.Excludes {
		if err := snapshot.ValidateExcludePattern(pat); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
	}
	return scopes, nil
}
