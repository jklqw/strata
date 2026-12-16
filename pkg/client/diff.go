package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// DiffRequest configures GET /v1/sandboxes/{id}/diff.
type DiffRequest struct {
	Kind        string
	Against     string
	To          string
	Prefix      string
	Change      string
	Cursor      string
	Limit       int
	HasLimit    bool
	ForceRehash bool
	TimeoutS    int
}

// DiffEntry describes one differing filesystem entry without exposing file contents.
type DiffEntry struct {
	Path          string   `json:"path,omitempty"`
	RawPathB64    string   `json:"raw_path_b64"`
	Change        string   `json:"change"`
	FromKind      string   `json:"from_kind,omitempty"`
	ToKind        string   `json:"to_kind,omitempty"`
	FromSize      int64    `json:"from_size,omitempty"`
	ToSize        int64    `json:"to_size,omitempty"`
	BytesDelta    int64    `json:"bytes_delta,omitempty"`
	ChangedFields []string `json:"changed_fields,omitempty"`
}

// DiffSummary aggregates counts, byte totals, and top-N largest changes.
type DiffSummary struct {
	AddedCount        int64       `json:"added_count"`
	ModifiedCount     int64       `json:"modified_count"`
	DeletedCount      int64       `json:"deleted_count"`
	TypeChangedCount  int64       `json:"type_changed_count"`
	MetadataCount     int64       `json:"metadata_count"`
	TotalChanges      int64       `json:"total_changes"`
	AddedBytes        int64       `json:"added_bytes"`
	ModifiedFromBytes int64       `json:"modified_from_bytes"`
	ModifiedBytes     int64       `json:"modified_bytes"`
	DeletedBytes      int64       `json:"deleted_bytes"`
	TypeChangedBytes  int64       `json:"type_changed_bytes"`
	MetadataBytes     int64       `json:"metadata_bytes"`
	NetBytesDelta     int64       `json:"net_bytes_delta"`
	TopChanges        []DiffEntry `json:"top_changes"`
}

// DiffResponse is returned by GET /v1/sandboxes/{id}/diff.
type DiffResponse struct {
	SandboxID           string      `json:"sandbox_id"`
	Kind                string      `json:"kind"`
	Against             string      `json:"against"`
	AgainstCheckpointID string      `json:"against_checkpoint_id,omitempty"`
	To                  string      `json:"to"`
	ToCheckpointID      string      `json:"to_checkpoint_id,omitempty"`
	Consistent          bool        `json:"consistent"`
	ConsistencyNote     string      `json:"consistency_note,omitempty"`
	IndexHits           uint64      `json:"index_hits"`
	IndexMisses         uint64      `json:"index_misses"`
	Truncated           bool        `json:"truncated,omitempty"`
	TruncatedReason     string      `json:"truncated_reason,omitempty"`
	Summary             DiffSummary `json:"summary"`
	Items               []DiffEntry `json:"items"`
	NextCursor          string      `json:"next_cursor,omitempty"`
}

// DiffSandbox computes a paginated streaming diff for sandboxID.
func (c *Client) DiffSandbox(ctx context.Context, sandboxID string, req DiffRequest) (DiffResponse, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return DiffResponse{}, fmt.Errorf("sandbox id must not be empty")
	}
	q := url.Values{}
	if strings.TrimSpace(req.Kind) != "" {
		q.Set("kind", strings.TrimSpace(req.Kind))
	}
	if strings.TrimSpace(req.Against) != "" {
		q.Set("against", strings.TrimSpace(req.Against))
	}
	if strings.TrimSpace(req.To) != "" {
		q.Set("to", strings.TrimSpace(req.To))
	}
	if req.Prefix != "" {
		q.Set("prefix", req.Prefix)
	}
	if strings.TrimSpace(req.Change) != "" {
		q.Set("change", strings.TrimSpace(req.Change))
	}
	if strings.TrimSpace(req.Cursor) != "" {
		q.Set("cursor", strings.TrimSpace(req.Cursor))
	}
	if req.HasLimit {
		q.Set("limit", strconv.Itoa(req.Limit))
	}
	if req.ForceRehash {
		q.Set("force_rehash", "true")
	}
	if req.TimeoutS > 0 {
		q.Set("timeout_s", strconv.Itoa(req.TimeoutS))
	}

	p := "/v1/sandboxes/" + url.PathEscape(sandboxID) + "/diff"
	if enc := q.Encode(); enc != "" {
		p += "?" + enc
	}
	var out DiffResponse
	err := c.DoJSON(ctx, http.MethodGet, p, nil, &out)
	return out, err
}
