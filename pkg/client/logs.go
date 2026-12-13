package client

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// LogEntry represents one redacted, timestamped sandbox console log line.
type LogEntry struct {
	TS   time.Time `json:"ts"`
	Line string    `json:"line"`
}

// LogsResponse wraps GET /v1/sandboxes/{id}/logs when follow=false.
type LogsResponse struct {
	SandboxID string     `json:"sandbox_id"`
	Entries   []LogEntry `json:"entries"`
	Truncated bool       `json:"truncated,omitempty"`
}

// LogsOptions parameterizes GET /v1/sandboxes/{id}/logs.
type LogsOptions struct {
	Tail  *int
	Since string
}

// GetSandboxLogs queries redacted console log entries for sandbox id.
func (c *Client) GetSandboxLogs(ctx context.Context, id string, opts LogsOptions) (*LogsResponse, error) {
	path := "/v1/sandboxes/" + url.PathEscape(id) + "/logs" + encodeLogsQuery(opts, false)
	var out LogsResponse
	if err := c.DoJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StreamSandboxLogs follows GET /v1/sandboxes/{id}/logs?follow=true via NDJSON until ctx cancels.
func (c *Client) StreamSandboxLogs(ctx context.Context, id string, opts LogsOptions, fn func(LogEntry) error) error {
	if fn == nil {
		return errors.New("logs callback must not be nil")
	}
	targetURL := c.baseURL + "/v1/sandboxes/" + url.PathEscape(id) + "/logs" + encodeLogsQuery(opts, true)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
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
		var ent LogEntry
		if err := json.Unmarshal([]byte(line), &ent); err != nil {
			return err
		}
		if err := fn(ent); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func encodeLogsQuery(opts LogsOptions, follow bool) string {
	q := url.Values{}
	if opts.Tail != nil {
		q.Set("tail", strconv.Itoa(*opts.Tail))
	}
	if strings.TrimSpace(opts.Since) != "" {
		q.Set("since", strings.TrimSpace(opts.Since))
	}
	if follow {
		q.Set("follow", "true")
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}
