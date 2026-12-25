package client

import (
	"context"
	"net/http"
	"net/url"
)

// SandboxStatsSample matches a single resource stats sample from /v1/stats and /v1/sandboxes/{id}/stats.
type SandboxStatsSample struct {
	Timestamp        string  `json:"timestamp"`
	SandboxID        string  `json:"sandbox_id"`
	OwnerID          string  `json:"owner_id"`
	State            string  `json:"state"`
	UptimeS          int64   `json:"uptime_s"`
	MemCurrentBytes  int64   `json:"mem_current_bytes"`
	MemPeakBytes     int64   `json:"mem_peak_bytes"`
	MemLimitBytes    int64   `json:"mem_limit_bytes"`
	CPUPercent       float64 `json:"cpu_percent"`
	CPUThrottledUsec int64   `json:"cpu_throttled_usec"`
	IOReadBPS        float64 `json:"io_read_bps"`
	IOWriteBPS       float64 `json:"io_write_bps"`
	PIDsCurrent      int64   `json:"pids_current"`
	NetRxBPS         float64 `json:"net_rx_bps"`
	NetTxBPS         float64 `json:"net_tx_bps"`
	DiskHomeBytes    int64   `json:"disk_home_bytes"`
	DiskSystemBytes  int64   `json:"disk_system_bytes"`
	DiskLimitBytes   int64   `json:"disk_limit_bytes"`
}

// SandboxStatsResponse matches GET /v1/sandboxes/{id}/stats.
type SandboxStatsResponse struct {
	SandboxID string               `json:"sandbox_id"`
	Latest    *SandboxStatsSample  `json:"latest"`
	History   []SandboxStatsSample `json:"history,omitempty"`
}

// OwnerStatsResponse matches GET /v1/stats?owner=.
type OwnerStatsResponse struct {
	Owner     string               `json:"owner"`
	Sandboxes []SandboxStatsSample `json:"sandboxes"`
}

// SandboxStats fetches latest (and optional history) resource stats for one sandbox.
func (c *Client) SandboxStats(ctx context.Context, sandboxID string, history int) (*SandboxStatsResponse, error) {
	p := "/v1/sandboxes/" + url.PathEscape(sandboxID) + "/stats"
	if history > 0 {
		q := url.Values{}
		q.Set("history", "true")
		p += "?" + q.Encode()
	}
	var out SandboxStatsResponse
	if err := c.DoJSON(ctx, http.MethodGet, p, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListStats fetches latest stats across all active sandboxes (optionally filtered by owner).
func (c *Client) ListStats(ctx context.Context, owner string) (*OwnerStatsResponse, error) {
	p := "/v1/stats"
	if owner != "" {
		q := url.Values{}
		q.Set("owner", owner)
		p += "?" + q.Encode()
	}
	var out OwnerStatsResponse
	if err := c.DoJSON(ctx, http.MethodGet, p, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
