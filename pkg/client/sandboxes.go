package client

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// SandboxLimits mirrors per-sandbox resource limits (§9.1).
type SandboxLimits struct {
	MemoryMB       int64 `json:"memory_mb"`
	CPUMillis      int64 `json:"cpu_millis"`
	CPUBurstMillis int64 `json:"cpu_burst_millis"`
	PIDs           int64 `json:"pids"`
	DiskMB         int64 `json:"disk_mb"`
	SwapMB         int64 `json:"swap_mb"`
	NetEgressKBps  int64 `json:"net_egress_kbps"`
}

// SandboxIdlePolicy mirrors automatic freeze, stop, and eviction thresholds.
type SandboxIdlePolicy struct {
	StopAfterS   int `json:"stop_after_s"`
	FreezeAfterS int `json:"freeze_after_s"`
	EvictAfterS  int `json:"evict_after_s"`
}

// SandboxHooks configures optional signed lifecycle webhook URLs (Appendix A.3).
type SandboxHooks struct {
	PreStart  string `json:"pre_start,omitempty"`
	PostStop  string `json:"post_stop,omitempty"`
	SecretRef string `json:"secret_ref,omitempty"`
}

// Sandbox represents a persisted sandbox returned by /v1/sandboxes endpoints.
type Sandbox struct {
	ID               string            `json:"id"`
	OwnerID          string            `json:"owner_id"`
	Name             string            `json:"name"`
	Username         string            `json:"username"`
	UID              uint32            `json:"uid"`
	Image            string            `json:"image"`
	Toolchains       []string          `json:"toolchains,omitempty"`
	Limits           SandboxLimits     `json:"limits"`
	IdlePolicy       SandboxIdlePolicy `json:"idle_policy"`
	Env              map[string]string `json:"env,omitempty"`
	Hooks            SandboxHooks      `json:"hooks,omitempty"`
	State            string            `json:"state"`
	UsernsSlot       *int64            `json:"userns_slot,omitempty"`
	UsernsUIDBase    uint32            `json:"userns_uid_base"`
	ProjIDSys        uint32            `json:"proj_id_sys"`
	ProjIDHome       uint32            `json:"proj_id_home"`
	IPAddr           string            `json:"ip_addr,omitempty"`
	KeepAlive        bool              `json:"keep_alive"`
	LastCheckpointID string            `json:"last_checkpoint_id,omitempty"`
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
	DeletedAt        *time.Time        `json:"deleted_at,omitempty"`
}

// CreateSandboxRequest parameterizes POST /v1/sandboxes.
type CreateSandboxRequest struct {
	OwnerID    string             `json:"owner_id"`
	Name       string             `json:"name"`
	Username   string             `json:"username"`
	UID        *uint32            `json:"uid,omitempty"`
	Image      string             `json:"image"`
	Toolchains []string           `json:"toolchains,omitempty"`
	Limits     *SandboxLimits     `json:"limits,omitempty"`
	IdlePolicy *SandboxIdlePolicy `json:"idle_policy,omitempty"`
	Env        map[string]string  `json:"env,omitempty"`
	Hooks      *SandboxHooks      `json:"hooks,omitempty"`
	KeepAlive  bool               `json:"keep_alive,omitempty"`
}

// UpdateSandboxRequest parameterizes PATCH /v1/sandboxes/{id}.
type UpdateSandboxRequest struct {
	Name       *string            `json:"name,omitempty"`
	Toolchains *[]string          `json:"toolchains,omitempty"`
	Limits     *SandboxLimits     `json:"limits,omitempty"`
	IdlePolicy *SandboxIdlePolicy `json:"idle_policy,omitempty"`
	Env        map[string]string  `json:"env,omitempty"`
	Hooks      *SandboxHooks      `json:"hooks,omitempty"`
	KeepAlive  *bool              `json:"keep_alive,omitempty"`
}

// CreateSandbox calls POST /v1/sandboxes.
func (c *Client) CreateSandbox(ctx context.Context, req CreateSandboxRequest) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/sandboxes", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListSandboxes calls GET /v1/sandboxes (optionally filtered by owner).
func (c *Client) ListSandboxes(ctx context.Context, ownerID string) ([]Sandbox, error) {
	path := "/v1/sandboxes"
	if strings.TrimSpace(ownerID) != "" {
		path += "?owner=" + url.QueryEscape(strings.TrimSpace(ownerID))
	}
	var resp struct {
		Sandboxes []Sandbox `json:"sandboxes"`
	}
	if err := c.DoJSON(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return resp.Sandboxes, nil
}

// GetSandbox calls GET /v1/sandboxes/{id}.
func (c *Client) GetSandbox(ctx context.Context, id string) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateSandbox calls PATCH /v1/sandboxes/{id}.
func (c *Client) UpdateSandbox(ctx context.Context, id string, req UpdateSandboxRequest) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodPatch, "/v1/sandboxes/"+url.PathEscape(id), req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteSandbox calls DELETE /v1/sandboxes/{id} with optional ?purge=true.
func (c *Client) DeleteSandbox(ctx context.Context, id string, purge bool) (*Sandbox, error) {
	path := "/v1/sandboxes/" + url.PathEscape(id)
	if purge {
		path += "?purge=true"
	}
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodDelete, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StartSandbox calls POST /v1/sandboxes/{id}:start.
func (c *Client) StartSandbox(ctx context.Context, id string) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+":start", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StopSandbox calls POST /v1/sandboxes/{id}:stop.
func (c *Client) StopSandbox(ctx context.Context, id string) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+":stop", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RestartSandbox calls POST /v1/sandboxes/{id}:restart.
func (c *Client) RestartSandbox(ctx context.Context, id string) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+":restart", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PauseSandbox calls POST /v1/sandboxes/{id}:pause.
func (c *Client) PauseSandbox(ctx context.Context, id string) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+":pause", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResumeSandbox calls POST /v1/sandboxes/{id}:resume.
func (c *Client) ResumeSandbox(ctx context.Context, id string) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+":resume", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
