package clone

import (
	"context"

	"github.com/jklqw/strata/internal/sandbox"
)

const (
	// JobKindClone is the async job kind persisted for POST /v1/sandboxes/{id}:clone.
	JobKindClone = "sandbox.clone"
)

// OwnerLocker acquires a shared per-owner lock so GC never runs concurrently with clone runs.
type OwnerLocker interface {
	RLockOwner(ownerID string) func()
}

// CapacityChecker verifies host capacity/admission limits prior to allocating clone resources.
type CapacityChecker interface {
	CheckAdmission(ctx context.Context, newLimits sandbox.Limits) error
}

// Request configures POST /v1/sandboxes/{id}:clone (S061, ADR-0016).
type Request struct {
	OwnerID       string          `json:"owner_id,omitempty"`
	Name          string          `json:"name"`
	CheckpointID  string          `json:"checkpoint_id,omitempty"`
	IncludeHome   *bool           `json:"include_home,omitempty"`
	IncludeSystem *bool           `json:"include_system,omitempty"`
	Username      string          `json:"username,omitempty"`
	Limits        *sandbox.Limits `json:"limits,omitempty"`
	Hooks         *sandbox.Hooks  `json:"hooks,omitempty"`
}

// Result is persisted inside jobs.result_json when a clone job finishes.
type Result struct {
	Sandbox            *sandbox.Sandbox `json:"sandbox"`
	SourceSandboxID    string           `json:"source_sandbox_id"`
	SystemCheckpointID string           `json:"system_checkpoint_id,omitempty"`
	HomeCheckpointID   string           `json:"home_checkpoint_id,omitempty"`
	DataChunksReused   int              `json:"data_chunks_reused"`
	ManifestBytesNew   int64            `json:"manifest_bytes_new"`
}
