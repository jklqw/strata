package client

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// GCRequest configures POST /v1/gc.
type GCRequest struct {
	OwnerID      string `json:"owner_id,omitempty"`
	DryRun       bool   `json:"dry_run,omitempty"`
	Force        bool   `json:"force,omitempty"`
	UnknownPurge bool   `json:"unknown_purge,omitempty"`
	Actor        string `json:"actor,omitempty"`
}

// GCUnknownBlobsSummary summarizes store blobs lacking daemon upload provenance in chunks.
type GCUnknownBlobsSummary struct {
	Count     int      `json:"count"`
	Bytes     int64    `json:"bytes"`
	SampleIDs []string `json:"sample_ids,omitempty"`
}

// GCOwnerReport summarizes mark-and-sweep GC results for a single owner.
type GCOwnerReport struct {
	OwnerID              string                `json:"owner_id"`
	ReferencedChunks     int                   `json:"referenced_chunks"`
	StoreBlobs           int                   `json:"store_blobs"`
	TombstonedNew        int                   `json:"tombstoned_new"`
	PendingGraceCount    int                   `json:"pending_grace_count"`
	EligibleCount        int                   `json:"eligible_count"`
	DeletedCount         int                   `json:"deleted_count"`
	FreedBytes           int64                 `json:"freed_bytes"`
	WouldDeleteCount     int                   `json:"would_delete_count"`
	WouldFreeBytes       int64                 `json:"would_free_bytes"`
	WouldDeleteIDs       []string              `json:"would_delete_ids,omitempty"`
	UnknownBlobs         GCUnknownBlobsSummary `json:"unknown_blobs"`
	Aborted              bool                  `json:"aborted,omitempty"`
	AbortReason          string                `json:"abort_reason,omitempty"`
	SanityBrakeTriggered bool                  `json:"sanity_brake_triggered,omitempty"`
}

// GCReport aggregates mark-and-sweep GC output across targeted owners.
type GCReport struct {
	RunID             string                `json:"run_id"`
	DryRun            bool                  `json:"dry_run"`
	Force             bool                  `json:"force"`
	UnknownPurge      bool                  `json:"unknown_purge,omitempty"`
	GraceSeconds      int64                 `json:"grace_seconds"`
	TotalDeleted      int                   `json:"total_deleted"`
	TotalFreedBytes   int64                 `json:"total_freed_bytes"`
	TotalWouldDelete  int                   `json:"total_would_delete"`
	TotalWouldFree    int64                 `json:"total_would_free_bytes"`
	TotalPendingGrace int                   `json:"total_pending_grace"`
	UnknownBlobs      GCUnknownBlobsSummary `json:"unknown_blobs"`
	Owners            []GCOwnerReport       `json:"owners"`
}

// OwnerUsage reports aggregated per-owner storage usage and BlobStore drift telemetry.
type OwnerUsage struct {
	OwnerID                      string `json:"owner_id"`
	SandboxCount                 int    `json:"sandbox_count"`
	HomeBytes                    int64  `json:"home_bytes"`
	SystemDiffBytes              int64  `json:"system_diff_bytes"`
	CheckpointsUniqueBytes       int64  `json:"checkpoints_unique_bytes"`
	CheckpointsUnreferencedBytes int64  `json:"checkpoints_unreferenced_bytes"`
	DBTrackedChunkBytes          int64  `json:"db_tracked_chunk_bytes"`
	BlobStoreUsageBytes          int64  `json:"blobstore_usage_bytes"`
	DriftBytes                   int64  `json:"drift_bytes"`
	DriftDetected                bool   `json:"drift_detected"`
	SharedBaseExcluded           bool   `json:"shared_base_excluded"`
}

// SandboxUsage reports storage usage for one sandbox (shared base excluded).
type SandboxUsage struct {
	SandboxID              string `json:"sandbox_id"`
	OwnerID                string `json:"owner_id"`
	HomeBytes              int64  `json:"home_bytes"`
	SystemDiffBytes        int64  `json:"system_diff_bytes"`
	DiskTotalBytes         int64  `json:"disk_total_bytes"`
	DiskLimitBytes         int64  `json:"disk_limit_bytes"`
	CheckpointsUniqueBytes int64  `json:"checkpoints_unique_bytes"`
	CheckpointsCount       int    `json:"checkpoints_count"`
	SharedBaseExcluded     bool   `json:"shared_base_excluded"`
}

// RunGC invokes POST /v1/gc.
func (c *Client) RunGC(ctx context.Context, req GCRequest) (GCReport, error) {
	var out GCReport
	err := c.DoJSON(ctx, http.MethodPost, "/v1/gc", req, &out)
	return out, err
}

// OwnerUsage queries GET /v1/owners/{owner}/usage.
func (c *Client) OwnerUsage(ctx context.Context, ownerID string) (OwnerUsage, error) {
	if strings.TrimSpace(ownerID) == "" {
		return OwnerUsage{}, fmt.Errorf("owner id must not be empty")
	}
	var out OwnerUsage
	err := c.DoJSON(ctx, http.MethodGet, "/v1/owners/"+url.PathEscape(strings.TrimSpace(ownerID))+"/usage", nil, &out)
	return out, err
}

// SandboxUsage queries GET /v1/sandboxes/{id}/usage.
func (c *Client) SandboxUsage(ctx context.Context, sandboxID string) (SandboxUsage, error) {
	if strings.TrimSpace(sandboxID) == "" {
		return SandboxUsage{}, fmt.Errorf("sandbox id must not be empty")
	}
	var out SandboxUsage
	err := c.DoJSON(ctx, http.MethodGet, "/v1/sandboxes/"+url.PathEscape(strings.TrimSpace(sandboxID))+"/usage", nil, &out)
	return out, err
}
