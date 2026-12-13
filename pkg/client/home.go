package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// HomeTreeEntry represents one item in GET /v1/sandboxes/{id}/home/tree.
type HomeTreeEntry struct {
	Path                string    `json:"path"`
	RawPathBase64       string    `json:"raw_path_b64,omitempty"`
	Name                string    `json:"name"`
	Type                string    `json:"type"`
	Size                int64     `json:"size"`
	Mode                string    `json:"mode"`
	MTime               time.Time `json:"mtime"`
	ETag                string    `json:"etag,omitempty"`
	SymlinkTarget       string    `json:"symlink_target,omitempty"`
	SymlinkTargetBase64 string    `json:"symlink_target_b64,omitempty"`
	Flags               []string  `json:"flags,omitempty"`
	Unsupported         bool      `json:"unsupported,omitempty"`
}

// HomeTreeOptions configures ListHomeTree.
type HomeTreeOptions struct {
	Prefix    string
	Cursor    string
	Limit     int
	MaxDepth  int
	Recursive *bool
}

// HomeTreeResponse wraps paged home tree results.
type HomeTreeResponse struct {
	Entries    []HomeTreeEntry `json:"entries"`
	NextCursor string          `json:"next_cursor,omitempty"`
	Truncated  bool            `json:"truncated"`
	Warnings   []string        `json:"warnings,omitempty"`
}

// HomeFileMeta represents metadata returned by PutHomeFile.
type HomeFileMeta struct {
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	Mode      string    `json:"mode"`
	MTime     time.Time `json:"mtime"`
	ETag      string    `json:"etag"`
	UID       int       `json:"uid"`
	GID       int       `json:"gid"`
	Created   bool      `json:"created,omitempty"`
	NLink     uint64    `json:"nlink,omitempty"`
	Hardlinks bool      `json:"hardlinks,omitempty"`
}

// HomePutOptions configures PutHomeFile.
type HomePutOptions struct {
	Mode        string
	IfMatch     string
	IfNoneMatch string
	Mkdirs      *bool
}

// HomeMoveRequest parameterizes MoveHomePath.
type HomeMoveRequest struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Overwrite bool   `json:"overwrite,omitempty"`
	Mkdirs    bool   `json:"mkdirs,omitempty"`
}

// HomeMoveResponse represents POST /v1/sandboxes/{id}/home:move.
type HomeMoveResponse struct {
	From  string        `json:"from"`
	To    string        `json:"to"`
	Entry HomeTreeEntry `json:"entry"`
}

// HomeDeleteResult represents DELETE /v1/sandboxes/{id}/home/files/{path}.
type HomeDeleteResult struct {
	Path           string `json:"path"`
	Deleted        bool   `json:"deleted"`
	EntriesDeleted int    `json:"entries_deleted"`
}

// ListHomeTree calls GET /v1/sandboxes/{id}/home/tree.
func (c *Client) ListHomeTree(ctx context.Context, sandboxID string, opts HomeTreeOptions) (*HomeTreeResponse, error) {
	q := url.Values{}
	if opts.Prefix != "" {
		q.Set("prefix", opts.Prefix)
	}
	if opts.Cursor != "" {
		q.Set("cursor", opts.Cursor)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.MaxDepth > 0 {
		q.Set("max_depth", strconv.Itoa(opts.MaxDepth))
	}
	if opts.Recursive != nil {
		q.Set("recursive", strconv.FormatBool(*opts.Recursive))
	}
	path := fmt.Sprintf("/v1/sandboxes/%s/home/tree", url.PathEscape(strings.TrimSpace(sandboxID)))
	if enc := q.Encode(); enc != "" {
		path += "?" + enc
	}
	var out HomeTreeResponse
	if err := c.DoJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetHomeFile streams GET /v1/sandboxes/{id}/home/files/{path} into dst and returns response status & ETag.
func (c *Client) GetHomeFile(ctx context.Context, sandboxID, relPath string, dst io.Writer, rangeHeader, ifNoneMatch string) (int, string, error) {
	p := fmt.Sprintf("/v1/sandboxes/%s/home/files/%s", url.PathEscape(strings.TrimSpace(sandboxID)), escapeRelPath(relPath))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+p, nil)
	if err != nil {
		return 0, "", err
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if rangeHeader != "" {
		req.Header.Set("Range", rangeHeader)
	}
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()

	etag := resp.Header.Get("ETag")
	if resp.StatusCode == http.StatusNotModified {
		return resp.StatusCode, etag, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, etag, parseAPIError(resp)
	}
	if dst != nil {
		if _, err := io.Copy(dst, resp.Body); err != nil {
			return resp.StatusCode, etag, err
		}
	}
	return resp.StatusCode, etag, nil
}

// PutHomeFile uploads src atomically via PUT /v1/sandboxes/{id}/home/files/{path}.
func (c *Client) PutHomeFile(ctx context.Context, sandboxID, relPath string, src io.Reader, opts HomePutOptions) (*HomeFileMeta, error) {
	q := url.Values{}
	if opts.Mode != "" {
		q.Set("mode", opts.Mode)
	}
	if opts.Mkdirs != nil {
		q.Set("mkdirs", strconv.FormatBool(*opts.Mkdirs))
	}
	p := fmt.Sprintf("/v1/sandboxes/%s/home/files/%s", url.PathEscape(strings.TrimSpace(sandboxID)), escapeRelPath(relPath))
	if enc := q.Encode(); enc != "" {
		p += "?" + enc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.baseURL+p, src)
	if err != nil {
		return nil, err
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if opts.IfMatch != "" {
		req.Header.Set("If-Match", opts.IfMatch)
	}
	if opts.IfNoneMatch != "" {
		req.Header.Set("If-None-Match", opts.IfNoneMatch)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, parseAPIError(resp)
	}
	var out HomeFileMeta
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("decode put home response: %w", err)
	}
	return &out, nil
}

// DeleteHomePath calls DELETE /v1/sandboxes/{id}/home/files/{path}.
func (c *Client) DeleteHomePath(ctx context.Context, sandboxID, relPath string, recursive bool) (*HomeDeleteResult, error) {
	p := fmt.Sprintf("/v1/sandboxes/%s/home/files/%s", url.PathEscape(strings.TrimSpace(sandboxID)), escapeRelPath(relPath))
	if recursive {
		p += "?recursive=true"
	}
	var out HomeDeleteResult
	if err := c.DoJSON(ctx, http.MethodDelete, p, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// MoveHomePath calls POST /v1/sandboxes/{id}/home:move.
func (c *Client) MoveHomePath(ctx context.Context, sandboxID string, req HomeMoveRequest) (*HomeMoveResponse, error) {
	p := fmt.Sprintf("/v1/sandboxes/%s/home:move", url.PathEscape(strings.TrimSpace(sandboxID)))
	var out HomeMoveResponse
	if err := c.DoJSON(ctx, http.MethodPost, p, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func escapeRelPath(relPath string) string {
	parts := strings.Split(relPath, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return strings.Join(parts, "/")
}
