package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// OOMEvent matches a single OOM diagnostic record from GET /v1/sandboxes/{id}/oom.
type OOMEvent struct {
	ID               int64            `json:"id"`
	SandboxID        string           `json:"sandbox_id"`
	OwnerID          string           `json:"owner_id"`
	OOMCount         int64            `json:"oom_count"`
	OOMKillCount     int64            `json:"oom_kill_count"`
	MemPeakBytes     int64            `json:"mem_peak_bytes"`
	MemLimitBytes    int64            `json:"mem_limit_bytes"`
	PIDsCurrent      int64            `json:"pids_current"`
	CPUThrottledUsec int64            `json:"cpu_throttled_usec"`
	ScopeKilled      bool             `json:"scope_killed"`
	MemoryStat       map[string]int64 `json:"memory_stat,omitempty"`
	ActionTaken      string           `json:"action_taken"`
	OccurredAt       time.Time        `json:"occurred_at"`
}

// OOMHistoryResponse matches the response of GET /v1/sandboxes/{id}/oom.
type OOMHistoryResponse struct {
	SandboxID string     `json:"sandbox_id"`
	Events    []OOMEvent `json:"events"`
}

// ListOOMEvents fetches bounded OOM diagnostic history for one sandbox.
func (c *Client) ListOOMEvents(ctx context.Context, sandboxID string) (*OOMHistoryResponse, error) {
	p := "/v1/sandboxes/" + url.PathEscape(sandboxID) + "/oom"
	var out OOMHistoryResponse
	if err := c.DoJSON(ctx, http.MethodGet, p, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
