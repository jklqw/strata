package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// RebaseRequest configures POST /v1/sandboxes/{id}:rebase (EXPERIMENTAL).
type RebaseRequest struct {
	ToImage      string         `json:"to_image"`
	Name         string         `json:"name,omitempty"`
	CheckpointID string         `json:"checkpoint_id,omitempty"`
	IncludeHome  *bool          `json:"include_home,omitempty"`
	Apply        bool           `json:"apply,omitempty"`
	DryRun       *bool          `json:"dry_run,omitempty"`
	ForceIPv4    *bool          `json:"force_ipv4,omitempty"`
	EtcAllowList []string       `json:"etc_allow_list,omitempty"`
	Limits       *SandboxLimits `json:"limits,omitempty"`
	Hooks        *SandboxHooks  `json:"hooks,omitempty"`
}

// RebaseJobResponse is returned with 202 Accepted when queueing POST /v1/sandboxes/{id}:rebase.
type RebaseJobResponse struct {
	JobID        string `json:"job_id"`
	Job          Job    `json:"job"`
	Experimental bool   `json:"experimental"`
}

// RebasePackageChange describes a manual or base package change across images.
type RebasePackageChange struct {
	Name           string `json:"name"`
	FromVersion    string `json:"from_version,omitempty"`
	ToVersion      string `json:"to_version,omitempty"`
	VersionChanged bool   `json:"version_changed,omitempty"`
	Note           string `json:"note,omitempty"`
}

// RebasePlan describes the package replay plan and /etc carryover list.
type RebasePlan struct {
	Experimental               bool                  `json:"experimental"`
	FromImage                  string                `json:"from_image"`
	ToImage                    string                `json:"to_image"`
	ToInstall                  []string              `json:"to_install"`
	AlreadyInBase              []RebasePackageChange `json:"already_in_base,omitempty"`
	BaseVersionDrift           []RebasePackageChange `json:"base_version_drift,omitempty"`
	Conflicts                  []string              `json:"conflicts,omitempty"`
	DpkgDBExcludedPatterns     []string              `json:"dpkg_db_excluded_patterns"`
	DpkgExclusionRationale     string                `json:"dpkg_exclusion_rationale"`
	EtcAllowList               []string              `json:"etc_allow_list,omitempty"`
	EtcCarriedOver             []string              `json:"etc_carried_over,omitempty"`
	EtcNotCarriedOver          []string              `json:"etc_not_carried_over,omitempty"`
	EtcNotCarriedOverTotal     int                   `json:"etc_not_carried_over_total"`
	EtcNotCarriedOverTruncated bool                  `json:"etc_not_carried_over_truncated,omitempty"`
	SourceAptSourcesCount      int                   `json:"source_apt_sources_count"`
	SourceAptKeyringsCount     int                   `json:"source_apt_keyrings_count"`
	Warnings                   []string              `json:"warnings,omitempty"`
}

// RebaseStepResult records one executed step inside a rebased sandbox.
type RebaseStepResult struct {
	Step      string `json:"step"`
	ExitCode  int    `json:"exit_code"`
	Output    string `json:"output,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
}

// RebaseReport is the decoded Job.Result payload for sandbox.rebase jobs.
type RebaseReport struct {
	Experimental       bool               `json:"experimental"`
	Status             string             `json:"status"`
	Applied            bool               `json:"applied"`
	SourceSandboxID    string             `json:"source_sandbox_id"`
	SourceCheckpointID string             `json:"source_checkpoint_id"`
	HomeCheckpointID   string             `json:"home_checkpoint_id,omitempty"`
	TargetSandbox      *Sandbox           `json:"target_sandbox,omitempty"`
	TargetSandboxID    string             `json:"target_sandbox_id,omitempty"`
	Plan               RebasePlan         `json:"plan"`
	Steps              []RebaseStepResult `json:"steps,omitempty"`
	HeldPackages       []string           `json:"held_packages,omitempty"`
	DpkgAuditClean     bool               `json:"dpkg_audit_clean"`
	AptCheckPassed     bool               `json:"apt_check_passed"`
	Warnings           []string           `json:"warnings,omitempty"`
	Errors             []string           `json:"errors,omitempty"`
	CompletedAt        time.Time          `json:"completed_at"`
}

// RebaseSandbox queues an asynchronous experimental rebase job (dry-run by default).
func (c *Client) RebaseSandbox(ctx context.Context, sandboxID string, req RebaseRequest, idempotencyKey string) (RebaseJobResponse, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return RebaseJobResponse{}, fmt.Errorf("sandbox id must not be empty")
	}
	var hdrs map[string]string
	if strings.TrimSpace(idempotencyKey) != "" {
		hdrs = map[string]string{"Idempotency-Key": strings.TrimSpace(idempotencyKey)}
	}
	var out RebaseJobResponse
	err := c.DoJSONWithHeaders(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(sandboxID)+":rebase", req, &out, hdrs)
	return out, err
}
