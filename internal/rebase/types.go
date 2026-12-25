package rebase

import (
	"errors"
	"time"

	"github.com/jklqw/strata/internal/sandbox"
)

const (
	// JobKindRebase is the persistent jobs.Runner kind for POST /v1/sandboxes/{id}:rebase.
	JobKindRebase = "sandbox.rebase"

	// StatusReady indicates apply mode succeeded and post-checks (dpkg --audit, apt-get check) passed.
	StatusReady = "ready"
	// StatusRebaseFailed indicates the new sandbox was created/hydrated but apt replay or post-checks failed.
	StatusRebaseFailed = "rebase_failed"
	// StatusDryRun indicates a dry-run rebase plan completed without creating or mutating any sandbox.
	StatusDryRun = "dry_run"

	// MaxCapturedOutputBytes caps captured apt/dpkg stdout+stderr per step inside reports.
	MaxCapturedOutputBytes = 64 * 1024
	// MaxEtcReportedPaths caps enumerated non-carried /etc paths in a single report payload.
	MaxEtcReportedPaths = 2000
)

var (
	// ErrInvalidRequest indicates malformed rebase inputs, unknown target image, or unsafe etc_allow_list entries.
	ErrInvalidRequest = errors.New("rebase: invalid request")
	// ErrFeatureDisabled indicates experimental.rebase is false in daemon configuration.
	ErrFeatureDisabled = errors.New("rebase: experimental feature is disabled")
	// ErrNotFound indicates source sandbox, checkpoint, or target image does not exist.
	ErrNotFound = errors.New("rebase: not found")
	// ErrConflict indicates sandbox state or name conflicts, or a checkpoint missing package manifest metadata.
	ErrConflict = errors.New("rebase: conflict")
	// ErrCrossOwner indicates an owner mismatch between sandbox and checkpoint.
	ErrCrossOwner = errors.New("rebase: cross-owner operation forbidden")
	// ErrCheckpointMissing indicates source checkpoint data is missing, corrupt, or unreachable.
	ErrCheckpointMissing = errors.New("rebase: checkpoint unavailable")
	// ErrCapacityExceeded indicates host admission control rejected the new rebased sandbox.
	ErrCapacityExceeded = errors.New("rebase: host capacity exceeded")
)

// Request configures POST /v1/sandboxes/{id}:rebase.
type Request struct {
	ToImage      string          `json:"to_image"`
	Name         string          `json:"name,omitempty"`
	CheckpointID string          `json:"checkpoint_id,omitempty"`
	IncludeHome  *bool           `json:"include_home,omitempty"`
	Apply        bool            `json:"apply,omitempty"`
	DryRun       *bool           `json:"dry_run,omitempty"`
	ForceIPv4    *bool           `json:"force_ipv4,omitempty"`
	EtcAllowList []string        `json:"etc_allow_list,omitempty"`
	Limits       *sandbox.Limits `json:"limits,omitempty"`
	Hooks        *sandbox.Hooks  `json:"hooks,omitempty"`
}

// PackageChange describes a manual or base package difference across source and target images.
type PackageChange struct {
	Name           string `json:"name"`
	FromVersion    string `json:"from_version,omitempty"`
	ToVersion      string `json:"to_version,omitempty"`
	VersionChanged bool   `json:"version_changed,omitempty"`
	Note           string `json:"note,omitempty"`
}

// Plan summarizes package replay actions, base divergence, dpkg exclusions, and explicit /etc carryover rules.
type Plan struct {
	Experimental               bool            `json:"experimental"`
	FromImage                  string          `json:"from_image"`
	ToImage                    string          `json:"to_image"`
	ToInstall                  []string        `json:"to_install"`
	AlreadyInBase              []PackageChange `json:"already_in_base,omitempty"`
	BaseVersionDrift           []PackageChange `json:"base_version_drift,omitempty"`
	Conflicts                  []string        `json:"conflicts,omitempty"`
	DpkgDBExcludedPatterns     []string        `json:"dpkg_db_excluded_patterns"`
	DpkgExclusionRationale     string          `json:"dpkg_exclusion_rationale"`
	EtcAllowList               []string        `json:"etc_allow_list,omitempty"`
	EtcCarriedOver             []string        `json:"etc_carried_over,omitempty"`
	EtcNotCarriedOver          []string        `json:"etc_not_carried_over,omitempty"`
	EtcNotCarriedOverTotal     int             `json:"etc_not_carried_over_total"`
	EtcNotCarriedOverTruncated bool            `json:"etc_not_carried_over_truncated,omitempty"`
	SourceAptSourcesCount      int             `json:"source_apt_sources_count"`
	SourceAptKeyringsCount     int             `json:"source_apt_keyrings_count"`
	Warnings                   []string        `json:"warnings,omitempty"`
}

// StepResult captures bounded output from an inside-sandbox replay or post-check execution.
type StepResult struct {
	Step      string `json:"step"`
	ExitCode  int    `json:"exit_code"`
	Output    string `json:"output,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Report is persisted on jobs.result_json and rebase_runs.report_json for both dry-run and apply modes.
type Report struct {
	Experimental       bool             `json:"experimental"`
	Status             string           `json:"status"` // "dry_run", "ready", or "rebase_failed"
	Applied            bool             `json:"applied"`
	SourceSandboxID    string           `json:"source_sandbox_id"`
	SourceCheckpointID string           `json:"source_checkpoint_id"`
	HomeCheckpointID   string           `json:"home_checkpoint_id,omitempty"`
	TargetSandbox      *sandbox.Sandbox `json:"target_sandbox,omitempty"`
	TargetSandboxID    string           `json:"target_sandbox_id,omitempty"`
	Plan               Plan             `json:"plan"`
	Steps              []StepResult     `json:"steps,omitempty"`
	HeldPackages       []string         `json:"held_packages,omitempty"`
	DpkgAuditClean     bool             `json:"dpkg_audit_clean"`
	AptCheckPassed     bool             `json:"apt_check_passed"`
	Warnings           []string         `json:"warnings,omitempty"`
	Errors             []string         `json:"errors,omitempty"`
	CompletedAt        time.Time        `json:"completed_at"`
}
