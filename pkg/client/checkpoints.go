package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Checkpoint describes a committed sandbox checkpoint.
type Checkpoint struct {
	ID                 string     `json:"id"`
	SandboxID          string     `json:"sandbox_id"`
	OwnerID            string     `json:"owner_id"`
	Seq                uint64     `json:"seq"`
	Scope              string     `json:"scope"`
	Kind               string     `json:"kind"`
	Label              string     `json:"label,omitempty"`
	Pinned             bool       `json:"pinned"`
	ExpiresAt          *time.Time `json:"expires_at,omitempty"`
	ManifestBlobID     string     `json:"manifest_blob_id"`
	ManifestSHA256     string     `json:"manifest_sha256"`
	ParentManifestHash string     `json:"parent_manifest_hash,omitempty"`
	TreeSummaryHash    string     `json:"tree_summary_hash"`
	BaseImageDigest    string     `json:"base_image_digest,omitempty"`
	EntryCount         uint64     `json:"entry_count"`
	BytesRaw           int64      `json:"bytes_raw"`
	BytesStored        int64      `json:"bytes_stored"`
	Status             string     `json:"status"`
	CreatedAt          time.Time  `json:"created_at"`
	CompletedAt        *time.Time `json:"completed_at,omitempty"`
}

// CreateCheckpointRequest configures POST /v1/sandboxes/{id}/checkpoints.
type CreateCheckpointRequest struct {
	Scope       string   `json:"scope,omitempty"`
	Mode        string   `json:"mode,omitempty"`
	Kind        string   `json:"kind,omitempty"`
	Label       string   `json:"label,omitempty"`
	ForceRehash bool     `json:"force_rehash,omitempty"`
	FullVerify  bool     `json:"full_verify,omitempty"`
	Excludes    []string `json:"excludes,omitempty"`
}

// CheckpointJobResponse is returned with 202 Accepted when submitting a checkpoint job.
type CheckpointJobResponse struct {
	JobID string `json:"job_id"`
	Job   Job    `json:"job"`
}

// CreateCheckpointResult is decoded from Job.Result after a checkpoint job completes.
type CreateCheckpointResult struct {
	Checkpoints    []Checkpoint `json:"checkpoints"`
	ChunksUploaded int64        `json:"chunks_uploaded"`
	ChunksDeduped  int64        `json:"chunks_deduped"`
	BytesUploaded  int64        `json:"bytes_uploaded"`
}

// CreateCheckpoint submits an asynchronous checkpoint job for sandboxID.
func (c *Client) CreateCheckpoint(ctx context.Context, sandboxID string, req CreateCheckpointRequest, idempotencyKey string) (CheckpointJobResponse, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return CheckpointJobResponse{}, fmt.Errorf("sandbox id must not be empty")
	}
	var hdrs map[string]string
	if strings.TrimSpace(idempotencyKey) != "" {
		hdrs = map[string]string{"Idempotency-Key": strings.TrimSpace(idempotencyKey)}
	}
	var out CheckpointJobResponse
	err := c.DoJSONWithHeaders(ctx, http.MethodPost, "/v1/sandboxes/"+url.PathEscape(sandboxID)+"/checkpoints", req, &out, hdrs)
	return out, err
}

// ListCheckpoints lists committed checkpoints for sandboxID (optionally filtered by scope).
func (c *Client) ListCheckpoints(ctx context.Context, sandboxID, scope string) ([]Checkpoint, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return nil, fmt.Errorf("sandbox id must not be empty")
	}
	p := "/v1/sandboxes/" + url.PathEscape(sandboxID) + "/checkpoints"
	if strings.TrimSpace(scope) != "" {
		q := url.Values{}
		q.Set("scope", strings.TrimSpace(scope))
		p += "?" + q.Encode()
	}
	var out struct {
		Checkpoints []Checkpoint `json:"checkpoints"`
	}
	if err := c.DoJSON(ctx, http.MethodGet, p, nil, &out); err != nil {
		return nil, err
	}
	if out.Checkpoints == nil {
		return []Checkpoint{}, nil
	}
	return out.Checkpoints, nil
}

// GetCheckpoint fetches metadata for a single checkpoint.
func (c *Client) GetCheckpoint(ctx context.Context, sandboxID, checkpointID string) (Checkpoint, error) {
	if strings.TrimSpace(sandboxID) == "" || strings.TrimSpace(checkpointID) == "" {
		return Checkpoint{}, fmt.Errorf("sandbox id and checkpoint id must not be empty")
	}
	var out Checkpoint
	err := c.DoJSON(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(sandboxID)+"/checkpoints/"+url.PathEscape(checkpointID), nil, &out)
	return out, err
}

// RestoreCheckpointRequest configures POST /v1/sandboxes/{id}/checkpoints/{cid}:restore.
type RestoreCheckpointRequest struct {
	Force bool   `json:"force,omitempty"`
	Actor string `json:"actor,omitempty"`
}

// RestoreCheckpointResult is decoded from Job.Result after a restore job completes.
type RestoreCheckpointResult struct {
	CheckpointID    string `json:"checkpoint_id"`
	SandboxID       string `json:"sandbox_id"`
	Scope           string `json:"scope"`
	Seq             uint64 `json:"seq"`
	TreeSummaryHash string `json:"tree_summary_hash"`
	EntriesRestored uint64 `json:"entries_restored"`
	BytesRestored   int64  `json:"bytes_restored"`
}

// RestoreCheckpoint submits an asynchronous verified restore/hydrate job for a checkpoint.
func (c *Client) RestoreCheckpoint(
	ctx context.Context,
	sandboxID, checkpointID string,
	req RestoreCheckpointRequest,
	idempotencyKey string,
) (CheckpointJobResponse, error) {
	if strings.TrimSpace(sandboxID) == "" || strings.TrimSpace(checkpointID) == "" {
		return CheckpointJobResponse{}, fmt.Errorf("sandbox id and checkpoint id must not be empty")
	}
	var hdrs map[string]string
	if strings.TrimSpace(idempotencyKey) != "" {
		hdrs = map[string]string{"Idempotency-Key": strings.TrimSpace(idempotencyKey)}
	}
	var out CheckpointJobResponse
	err := c.DoJSONWithHeaders(
		ctx,
		http.MethodPost,
		"/v1/sandboxes/"+url.PathEscape(sandboxID)+"/checkpoints/"+url.PathEscape(checkpointID)+":restore",
		req,
		&out,
		hdrs,
	)
	return out, err
}
