package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// SandboxCheckpointPolicy configures per-sandbox automatic checkpoint retention.
type SandboxCheckpointPolicy struct {
	KeepLastAuto int `json:"keep_last_auto"`
	KeepDaily    int `json:"keep_daily,omitempty"`
	KeepWeekly   int `json:"keep_weekly,omitempty"`
}

// SandboxHooks configures optional signed lifecycle webhook URLs (Appendix A.3).
type SandboxHooks struct {
	PreStart  string `json:"pre_start,omitempty"`
	PostStop  string `json:"post_stop,omitempty"`
	SecretRef string `json:"secret_ref,omitempty"`
}

// Sandbox represents a persisted sandbox returned by /v1/sandboxes endpoints.
type Sandbox struct {
	ID               string                  `json:"id"`
	OwnerID          string                  `json:"owner_id"`
	Name             string                  `json:"name"`
	Username         string                  `json:"username"`
	UID              uint32                  `json:"uid"`
	Image            string                  `json:"image"`
	Toolchains       []string                `json:"toolchains,omitempty"`
	Limits           SandboxLimits           `json:"limits"`
	IdlePolicy       SandboxIdlePolicy       `json:"idle_policy"`
	CheckpointPolicy SandboxCheckpointPolicy `json:"checkpoint_policy"`
	Env              map[string]string       `json:"env,omitempty"`
	Hooks            SandboxHooks            `json:"hooks,omitempty"`
	State            string                  `json:"state"`
	UsernsSlot       *int64                  `json:"userns_slot,omitempty"`
	UsernsUIDBase    uint32                  `json:"userns_uid_base"`
	ProjIDSys        uint32                  `json:"proj_id_sys"`
	ProjIDHome       uint32                  `json:"proj_id_home"`
	IPAddr           string                  `json:"ip_addr,omitempty"`
	KeepAlive        bool                    `json:"keep_alive"`
	LastCheckpointID string                  `json:"last_checkpoint_id,omitempty"`
	RebaseStatus     string                  `json:"rebase_status,omitempty"`
	LastActivityAt   *time.Time              `json:"last_activity_at,omitempty"`
	CreatedAt        time.Time               `json:"created_at"`
	UpdatedAt        time.Time               `json:"updated_at"`
	DeletedAt        *time.Time              `json:"deleted_at,omitempty"`
}

// CreateSandboxRequest parameterizes POST /v1/sandboxes.
type CreateSandboxRequest struct {
	OwnerID          string                   `json:"owner_id"`
	Name             string                   `json:"name"`
	Username         string                   `json:"username"`
	UID              *uint32                  `json:"uid,omitempty"`
	Image            string                   `json:"image"`
	Toolchains       []string                 `json:"toolchains,omitempty"`
	Limits           *SandboxLimits           `json:"limits,omitempty"`
	IdlePolicy       *SandboxIdlePolicy       `json:"idle_policy,omitempty"`
	CheckpointPolicy *SandboxCheckpointPolicy `json:"checkpoint_policy,omitempty"`
	Env              map[string]string        `json:"env,omitempty"`
	Hooks            *SandboxHooks            `json:"hooks,omitempty"`
	KeepAlive        bool                     `json:"keep_alive,omitempty"`
}

// UpdateSandboxRequest parameterizes PATCH /v1/sandboxes/{id}.
type UpdateSandboxRequest struct {
	Name             *string                  `json:"name,omitempty"`
	Toolchains       *[]string                `json:"toolchains,omitempty"`
	Limits           *SandboxLimits           `json:"limits,omitempty"`
	IdlePolicy       *SandboxIdlePolicy       `json:"idle_policy,omitempty"`
	CheckpointPolicy *SandboxCheckpointPolicy `json:"checkpoint_policy,omitempty"`
	Env              map[string]string        `json:"env,omitempty"`
	Hooks            *SandboxHooks            `json:"hooks,omitempty"`
	KeepAlive        *bool                    `json:"keep_alive,omitempty"`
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

// EvictSandboxRequest configures POST /v1/sandboxes/{id}:evict.
type EvictSandboxRequest struct {
	TakeCheckpoint *bool `json:"take_checkpoint,omitempty"`
}

// EvictSandbox calls POST /v1/sandboxes/{id}:evict.
func (c *Client) EvictSandbox(ctx context.Context, id string, req *EvictSandboxRequest) (*Sandbox, error) {
	var out Sandbox
	var body any
	if req != nil {
		body = req
	}
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+":evict", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// HydrateSandbox calls POST /v1/sandboxes/{id}:hydrate.
func (c *Client) HydrateSandbox(ctx context.Context, id string) (*Sandbox, error) {
	var out Sandbox
	if err := c.DoJSON(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+":hydrate", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CloneSandboxRequest configures POST /v1/sandboxes/{id}:clone.
type CloneSandboxRequest struct {
	OwnerID       string         `json:"owner_id,omitempty"`
	Name          string         `json:"name"`
	CheckpointID  string         `json:"checkpoint_id,omitempty"`
	IncludeHome   *bool          `json:"include_home,omitempty"`
	IncludeSystem *bool          `json:"include_system,omitempty"`
	Username      string         `json:"username,omitempty"`
	Limits        *SandboxLimits `json:"limits,omitempty"`
	Hooks         *SandboxHooks  `json:"hooks,omitempty"`
}

// CloneSandboxResult matches jobs.result_json when a clone job finishes.
type CloneSandboxResult struct {
	Sandbox            *Sandbox `json:"sandbox"`
	SourceSandboxID    string   `json:"source_sandbox_id"`
	SystemCheckpointID string   `json:"system_checkpoint_id,omitempty"`
	HomeCheckpointID   string   `json:"home_checkpoint_id,omitempty"`
	DataChunksReused   int      `json:"data_chunks_reused"`
	ManifestBytesNew   int64    `json:"manifest_bytes_new"`
}

// CloneSandbox queues POST /v1/sandboxes/{id}:clone and returns the accepted job handle.
func (c *Client) CloneSandbox(ctx context.Context, id string, req CloneSandboxRequest, idempotencyKey string) (CheckpointJobResponse, error) {
	if strings.TrimSpace(id) == "" {
		return CheckpointJobResponse{}, fmt.Errorf("sandbox id must not be empty")
	}
	var hdrs map[string]string
	if strings.TrimSpace(idempotencyKey) != "" {
		hdrs = map[string]string{"Idempotency-Key": strings.TrimSpace(idempotencyKey)}
	}
	var out CheckpointJobResponse
	err := c.DoJSONWithHeaders(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(id)+":clone", req, &out, hdrs)
	return out, err
}

// ExecRequest parameterizes POST /v1/sandboxes/{id}/exec.
type ExecRequest struct {
	Cmd      []string          `json:"cmd"`
	Env      map[string]string `json:"env,omitempty"`
	Cwd      string            `json:"cwd,omitempty"`
	User     string            `json:"user,omitempty"`
	TimeoutS int               `json:"timeout_s,omitempty"`
	TTY      bool              `json:"tty,omitempty"`
}

// ExecEvent represents one streamed NDJSON frame returned by POST /v1/sandboxes/{id}/exec.
type ExecEvent struct {
	Type       string    `json:"type"`
	Data       []byte    `json:"data,omitempty"`
	Stream     string    `json:"stream,omitempty"`
	LimitBytes int64     `json:"limit_bytes,omitempty"`
	ExitCode   *int      `json:"exit_code,omitempty"`
	DurationMS int64     `json:"duration_ms,omitempty"`
	TimedOut   bool      `json:"timed_out,omitempty"`
	Code       string    `json:"code,omitempty"`
	Message    string    `json:"message,omitempty"`
	TS         time.Time `json:"ts"`
}

// ExecResult aggregates streamed output and terminal status returned by Client.Exec.
type ExecResult struct {
	Stdout     []byte
	Stderr     []byte
	ExitCode   int
	DurationMS int64
	TimedOut   bool
	Truncated  bool
}

// ExecStream invokes POST /v1/sandboxes/{id}/exec (NDJSON) and passes each frame to fn.
func (c *Client) ExecStream(ctx context.Context, id string, reqBody ExecRequest, fn func(ExecEvent) error) error {
	if fn == nil {
		return errors.New("exec callback must not be nil")
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("encode exec request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/sandboxes/"+url.PathEscape(id)+"/exec", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/x-ndjson")
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}

	resp, err := c.sseClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return parseAPIError(resp)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var ev ExecEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return fmt.Errorf("decode exec event JSON: %w", err)
		}
		if err := fn(ev); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return fmt.Errorf("read exec stream: %w", err)
	}
	return nil
}

// Exec runs POST /v1/sandboxes/{id}/exec to completion and collects stdout, stderr, and exit metadata.
func (c *Client) Exec(ctx context.Context, id string, reqBody ExecRequest) (ExecResult, error) {
	var res ExecResult
	res.ExitCode = -1
	var execErr string
	err := c.ExecStream(ctx, id, reqBody, func(ev ExecEvent) error {
		switch ev.Type {
		case "stdout":
			res.Stdout = append(res.Stdout, ev.Data...)
		case "stderr":
			res.Stderr = append(res.Stderr, ev.Data...)
		case "truncated":
			res.Truncated = true
		case "error":
			execErr = ev.Message
		case "exit":
			if ev.ExitCode != nil {
				res.ExitCode = *ev.ExitCode
			}
			res.DurationMS = ev.DurationMS
			res.TimedOut = ev.TimedOut
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	if execErr != "" && !res.TimedOut && res.ExitCode < 0 {
		return res, errors.New(execErr)
	}
	return res, nil
}

// QuotaUsage mirrors GET /v1/sandboxes/{id}/quota output (S042).
type QuotaUsage struct {
	SandboxID       string `json:"sandbox_id"`
	ProjIDSys       uint32 `json:"proj_id_sys"`
	ProjIDHome      uint32 `json:"proj_id_home"`
	SystemDiffBytes uint64 `json:"system_diff_bytes"`
	HomeBytes       uint64 `json:"home_bytes"`
	TotalBytes      uint64 `json:"total_bytes"`
	LimitBytes      uint64 `json:"limit_bytes"`
	SystemInodes    uint64 `json:"system_inodes"`
	HomeInodes      uint64 `json:"home_inodes"`
	InodeLimit      uint64 `json:"inode_limit"`
	SysHardBytes    uint64 `json:"sys_hard_bytes"`
	HomeHardBytes   uint64 `json:"home_hard_bytes"`
	UsagePct        int    `json:"usage_pct"`
	Mode            string `json:"mode"`
}

// GetSandboxQuota queries per-sandbox home_bytes, system_diff_bytes, and enforced limits.
func (c *Client) GetSandboxQuota(ctx context.Context, id string) (*QuotaUsage, error) {
	var out QuotaUsage
	if err := c.DoJSON(ctx, "GET", "/v1/sandboxes/"+url.PathEscape(id)+"/quota", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
