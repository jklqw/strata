package sandbox

import (
	"context"
	"errors"
	"time"
)

// State represents the persisted lifecycle state of a sandbox.
type State string

const (
	// StateCreating indicates sandbox creation is in progress.
	StateCreating State = "creating"
	// StateStopped indicates a warm sandbox with local disk state and no running container.
	StateStopped State = "stopped"
	// StateStarting indicates container startup is in progress.
	StateStarting State = "starting"
	// StateRunning indicates an active running container.
	StateRunning State = "running"
	// StatePausing indicates cgroup freeze is in progress.
	StatePausing State = "pausing"
	// StatePaused indicates a frozen container.
	StatePaused State = "paused"
	// StateStopping indicates container shutdown is in progress.
	StateStopping State = "stopping"
	// StateEvicting indicates warm-to-cold eviction is in progress.
	StateEvicting State = "evicting"
	// StateCold indicates local upper/home data was evicted and only durable checkpoints remain.
	StateCold State = "cold"
	// StateHydrating indicates cold-to-warm hydration is in progress.
	StateHydrating State = "hydrating"
	// StateDeleting indicates soft deletion has occurred while local/checkpoint state still exists.
	StateDeleting State = "deleting"
	// StateDeleted indicates sandbox purge completed (terminal state).
	StateDeleted State = "deleted"
	// StateError indicates a failed lifecycle transition awaiting reconcile or intervention.
	StateError State = "error"
)

// CanTransition reports whether a lifecycle transition from -> to is permitted by §11.1.
func CanTransition(from, to State) bool {
	if from == to {
		return false
	}
	if to == StateError || to == StateDeleting {
		return from != StateDeleted
	}
	switch from {
	case StateCreating:
		return to == StateStopped
	case StateStopped:
		return to == StateStarting || to == StateEvicting
	case StateStarting:
		return to == StateRunning || to == StateStopping || to == StateStopped
	case StateRunning:
		return to == StatePausing || to == StateStopping || to == StateStopped
	case StatePausing:
		return to == StatePaused || to == StateRunning || to == StateStopping || to == StateStopped
	case StatePaused:
		return to == StateRunning || to == StateStopping || to == StateStopped
	case StateStopping:
		return to == StateStopped
	case StateEvicting:
		return to == StateCold || to == StateStopped
	case StateCold:
		return to == StateHydrating
	case StateHydrating:
		return to == StateStopped || to == StateCold
	case StateError:
		return to == StateStopped || to == StateStarting || to == StateStopping
	case StateDeleting:
		return to == StateDeleted
	case StateDeleted:
		return false
	default:
		return false
	}
}

var (
	// ErrNotFound is returned when the requested sandbox does not exist.
	ErrNotFound = errors.New("sandbox not found")
	// ErrAlreadyExists is returned when an active sandbox already uses the same owner_id and name.
	ErrAlreadyExists = errors.New("sandbox already exists")
	// ErrInvalidSpec is returned when sandbox specification fields fail §9.1 validation.
	ErrInvalidSpec = errors.New("invalid sandbox specification")
	// ErrLimitExceeded is returned when requested limits exceed configured host maxima.
	ErrLimitExceeded = errors.New("sandbox limits exceed host maximum")
	// ErrConflict is returned when an operation conflicts with the sandbox's current state.
	ErrConflict = errors.New("sandbox state conflict")
	// ErrImmutableField is returned when attempting to modify immutable fields (username, image) via PATCH.
	ErrImmutableField = errors.New("immutable sandbox field")
)

// Limits specifies per-sandbox resource limits (§9.1).
type Limits struct {
	MemoryMB       int64 `json:"memory_mb"`
	CPUMillis      int64 `json:"cpu_millis"`
	CPUBurstMillis int64 `json:"cpu_burst_millis"`
	PIDs           int64 `json:"pids"`
	DiskMB         int64 `json:"disk_mb"`
	SwapMB         int64 `json:"swap_mb"`
	NetEgressKBps  int64 `json:"net_egress_kbps"`
}

// IdlePolicy configures per-sandbox automatic freeze, stop, and eviction thresholds.
type IdlePolicy struct {
	StopAfterS   int `json:"stop_after_s"`
	FreezeAfterS int `json:"freeze_after_s"`
	EvictAfterS  int `json:"evict_after_s"`
}

// CheckpointPolicy configures per-sandbox automatic checkpoint retention (§10.5, S057).
type CheckpointPolicy struct {
	KeepLastAuto int `json:"keep_last_auto"`
	KeepDaily    int `json:"keep_daily,omitempty"`
	KeepWeekly   int `json:"keep_weekly,omitempty"`
}

// DefaultCheckpointPolicy returns Strata's baseline retention policy.
func DefaultCheckpointPolicy() CheckpointPolicy {
	return CheckpointPolicy{
		KeepLastAuto: 5,
		KeepDaily:    0,
		KeepWeekly:   0,
	}
}

// Hooks configures optional signed lifecycle webhook URLs (Appendix A.3).
type Hooks struct {
	PreStart  string `json:"pre_start,omitempty"`
	PostStop  string `json:"post_stop,omitempty"`
	SecretRef string `json:"secret_ref,omitempty"`
}

// Sandbox represents a persisted Strata sandbox and its resolved host allocations.
type Sandbox struct {
	ID               string            `json:"id"`
	OwnerID          string            `json:"owner_id"`
	Name             string            `json:"name"`
	Username         string            `json:"username"`
	UID              uint32            `json:"uid"`
	Image            string            `json:"image"`
	Toolchains       []string          `json:"toolchains,omitempty"`
	Limits           Limits            `json:"limits"`
	IdlePolicy       IdlePolicy        `json:"idle_policy"`
	CheckpointPolicy CheckpointPolicy  `json:"checkpoint_policy"`
	Env              map[string]string `json:"env,omitempty"`
	Hooks            Hooks             `json:"hooks,omitempty"`
	State            State             `json:"state"`
	UsernsSlot       *int64            `json:"userns_slot,omitempty"`
	UsernsUIDBase    uint32            `json:"userns_uid_base"`
	ProjIDSys        uint32            `json:"proj_id_sys"`
	ProjIDHome       uint32            `json:"proj_id_home"`
	IPAddr           string            `json:"ip_addr,omitempty"`
	KeepAlive        bool              `json:"keep_alive"`
	LastCheckpointID string            `json:"last_checkpoint_id,omitempty"`
	RebaseStatus     string            `json:"rebase_status,omitempty"`
	LastActivityAt   *time.Time        `json:"last_activity_at,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
	DeletedAt        *time.Time        `json:"deleted_at,omitempty"`
}

// CreateRequest defines the HTTP/manager input for creating a sandbox (§9.1).
type CreateRequest struct {
	OwnerID          string            `json:"owner_id"`
	Name             string            `json:"name"`
	Username         string            `json:"username"`
	UID              *uint32           `json:"uid,omitempty"`
	Image            string            `json:"image"`
	Toolchains       []string          `json:"toolchains,omitempty"`
	Limits           *Limits           `json:"limits,omitempty"`
	IdlePolicy       *IdlePolicy       `json:"idle_policy,omitempty"`
	CheckpointPolicy *CheckpointPolicy `json:"checkpoint_policy,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	Hooks            *Hooks            `json:"hooks,omitempty"`
	KeepAlive        bool              `json:"keep_alive,omitempty"`
}

// UpdateRequest defines mutable fields accepted by PATCH /v1/sandboxes/{id} (§14).
// Username and Image are rejected if present in JSON.
type UpdateRequest struct {
	Name             *string           `json:"name,omitempty"`
	Username         *string           `json:"username,omitempty"`
	Image            *string           `json:"image,omitempty"`
	Toolchains       *[]string         `json:"toolchains,omitempty"`
	Limits           *Limits           `json:"limits,omitempty"`
	IdlePolicy       *IdlePolicy       `json:"idle_policy,omitempty"`
	CheckpointPolicy *CheckpointPolicy `json:"checkpoint_policy,omitempty"`
	Env              map[string]string `json:"env,omitempty"`
	Hooks            *Hooks            `json:"hooks,omitempty"`
	KeepAlive        *bool             `json:"keep_alive,omitempty"`
}

// ListFilter filters listed sandboxes.
type ListFilter struct {
	OwnerID string
}

// UIDRangeAllocator reserves and releases contiguous host UID/GID slices per sandbox (S031).
type UIDRangeAllocator interface {
	Allocate(ctx context.Context, sandboxID string) (slot int64, uidBase uint32, err error)
	Release(ctx context.Context, sandboxID string) error
}

// LiveLimitsApplier updates kernel resource limits for active running or paused sandboxes (S035).
type LiveLimitsApplier interface {
	ApplyLimits(ctx context.Context, sandboxID string, limits Limits) error
}

// IPAllocator reserves and releases persistent IPv4 addresses per sandbox (S037).
type IPAllocator interface {
	AllocateIP(ctx context.Context, sandboxID string) (string, error)
	ReleaseIP(ctx context.Context, sandboxID string) error
}

// QuotaAllocator reserves and releases dual persistent XFS/ext4 project IDs per sandbox (S042).
type QuotaAllocator interface {
	Allocate(ctx context.Context, sandboxID string) (projSys, projHome uint32, err error)
	Release(ctx context.Context, sandboxID string) error
}
