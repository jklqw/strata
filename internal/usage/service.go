// Package usage provides per-sandbox and per-owner storage usage calculation and drift detection.
package usage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/quota"
	"github.com/jklqw/strata/internal/sandbox"
	"github.com/jklqw/strata/internal/store"
)

const (
	// DefaultDriftThresholdBytes is the absolute byte difference tolerated between
	// DB tracked chunk sizes and BlobStore.Usage before emitting usage.drift_detected.
	DefaultDriftThresholdBytes int64 = 1 << 20 // 1 MiB
	// DefaultDriftThresholdPct is the relative difference tolerated above the absolute floor.
	DefaultDriftThresholdPct = 0.05
)

var (
	// ErrInvalidRequest indicates invalid owner or sandbox identifier.
	ErrInvalidRequest = errors.New("usage: invalid request")
	// ErrNotFound indicates the requested sandbox does not exist.
	ErrNotFound = errors.New("usage: not found")
)

// SandboxLookup resolves sandbox records.
type SandboxLookup interface {
	Get(ctx context.Context, id string) (*sandbox.Sandbox, error)
	List(ctx context.Context, filter sandbox.ListFilter) ([]*sandbox.Sandbox, error)
}

// QuotaReader reads live local home and system-diff disk usage for a sandbox.
type QuotaReader interface {
	Usage(ctx context.Context, sandboxID string) (*quota.Usage, error)
}

// Options configures a usage Service.
type Options struct {
	DB                  *store.Store
	BlobStore           blobstore.BlobStore
	Sandboxes           SandboxLookup
	Quota               QuotaReader
	Bus                 *events.Bus
	DriftThresholdBytes int64
	DriftThresholdPct   float64
}

// SandboxUsage reports storage usage for one sandbox (excluding shared base/toolchain layers).
type SandboxUsage struct {
	SandboxID             string    `json:"sandbox_id"`
	OwnerID               string    `json:"owner_id"`
	State                 string    `json:"state,omitempty"`
	HomeBytes             int64     `json:"home_bytes"`
	SystemDiffBytes       int64     `json:"system_diff_bytes"`
	DiskTotalBytes        int64     `json:"disk_total_bytes"`
	DiskLimitBytes        int64     `json:"disk_limit_bytes"`
	DiskUsagePct          float64   `json:"disk_usage_pct"`
	CheckpointsUniqueByte int64     `json:"checkpoints_unique_bytes"`
	CheckpointsCount      int       `json:"checkpoints_count"`
	SharedBaseBytes       int64     `json:"shared_base_bytes"`
	SharedBaseExcluded    bool      `json:"shared_base_excluded"`
	LastMeasuredAt        time.Time `json:"last_measured_at"`
}

// OwnerUsage reports aggregated per-owner storage usage and BlobStore drift telemetry.
type OwnerUsage struct {
	OwnerID                      string         `json:"owner_id"`
	SandboxCount                 int            `json:"sandbox_count"`
	HomeBytes                    int64          `json:"home_bytes"`
	SystemDiffBytes              int64          `json:"system_diff_bytes"`
	DiskLimitBytes               int64          `json:"disk_limit_bytes"`
	CheckpointsUniqueBytes       int64          `json:"checkpoints_unique_bytes"`
	CheckpointsUnreferencedBytes int64          `json:"checkpoints_unreferenced_bytes"`
	DBTrackedChunkBytes          int64          `json:"db_tracked_chunk_bytes"`
	BlobStoreUsageBytes          int64          `json:"blobstore_usage_bytes"`
	DriftBytes                   int64          `json:"drift_bytes"`
	DriftDetected                bool           `json:"drift_detected"`
	SharedBaseExcluded           bool           `json:"shared_base_excluded"`
	LastMeasuredAt               time.Time      `json:"last_measured_at"`
	Sandboxes                    []SandboxUsage `json:"sandboxes,omitempty"`
}

type lastKnownDisk struct {
	home       int64
	systemDiff int64
	total      int64
	measuredAt time.Time
}

// Service computes per-sandbox and per-owner usage from SQLite chunk tables and live quota/blobstore readers.
type Service struct {
	db                  *store.Store
	blobs               blobstore.BlobStore
	sandboxes           SandboxLookup
	quota               QuotaReader
	bus                 *events.Bus
	driftThresholdBytes int64
	driftThresholdPct   float64
	mu                  sync.RWMutex
	lastDisk            map[string]lastKnownDisk
}

// NewService constructs a usage Service.
func NewService(opts Options) (*Service, error) {
	if opts.DB == nil || opts.Sandboxes == nil {
		return nil, fmt.Errorf("%w: db and sandboxes are required", ErrInvalidRequest)
	}
	absThresh := opts.DriftThresholdBytes
	if absThresh <= 0 {
		absThresh = DefaultDriftThresholdBytes
	}
	pctThresh := opts.DriftThresholdPct
	if pctThresh <= 0 {
		pctThresh = DefaultDriftThresholdPct
	}
	return &Service{
		db:                  opts.DB,
		blobs:               opts.BlobStore,
		sandboxes:           opts.Sandboxes,
		quota:               opts.Quota,
		bus:                 opts.Bus,
		driftThresholdBytes: absThresh,
		driftThresholdPct:   pctThresh,
		lastDisk:            make(map[string]lastKnownDisk),
	}, nil
}

// Sandbox returns storage usage for sandboxID (shared base excluded).
func (s *Service) Sandbox(ctx context.Context, sandboxID string) (SandboxUsage, error) {
	if err := sandbox.ValidateID(sandboxID); err != nil {
		return SandboxUsage{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	sb, err := s.sandboxes.Get(ctx, sandboxID)
	if err != nil {
		if errors.Is(err, sandbox.ErrNotFound) {
			return SandboxUsage{}, fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return SandboxUsage{}, err
	}

	now := time.Now().UTC()
	out := SandboxUsage{
		SandboxID:          sb.ID,
		OwnerID:            sb.OwnerID,
		State:              string(sb.State),
		DiskLimitBytes:     sb.Limits.DiskMB * 1024 * 1024,
		SharedBaseExcluded: true,
		LastMeasuredAt:     now,
	}

	if s.quota != nil && sb.State != sandbox.StateCold && sb.State != sandbox.StateDeleted {
		if q, qErr := s.quota.Usage(ctx, sb.ID); qErr == nil && q != nil {
			out.HomeBytes = uint64ToInt64(q.HomeBytes)
			out.SystemDiffBytes = uint64ToInt64(q.SystemDiffBytes)
			out.DiskTotalBytes = uint64ToInt64(q.TotalBytes)
			s.mu.Lock()
			s.lastDisk[sb.ID] = lastKnownDisk{
				home:       out.HomeBytes,
				systemDiff: out.SystemDiffBytes,
				total:      out.DiskTotalBytes,
				measuredAt: now,
			}
			s.mu.Unlock()
		}
	} else if sb.State == sandbox.StateCold {
		// Report last known local usage for cold sandboxes until next hydration.
		s.mu.RLock()
		prev, ok := s.lastDisk[sb.ID]
		s.mu.RUnlock()
		if ok {
			out.HomeBytes = prev.home
			out.SystemDiffBytes = prev.systemDiff
			out.DiskTotalBytes = prev.total
			out.LastMeasuredAt = prev.measuredAt
		}
	}
	if out.DiskLimitBytes > 0 {
		out.DiskUsagePct = math.Min(100, (float64(out.DiskTotalBytes)/float64(out.DiskLimitBytes))*100)
	}

	var uniqueBytes int64
	var ckptCount int
	if err := s.db.DB().QueryRowContext(
		ctx,
		`SELECT COALESCE(SUM(sz), 0) FROM (
			SELECT DISTINCT r.chunk_id, COALESCE(NULLIF(c.size_bytes, 0), r.size_bytes) AS sz
			FROM chunk_refs r
			JOIN checkpoints cp ON cp.id = r.checkpoint_id
			LEFT JOIN chunks c ON c.owner_id = r.owner_id AND c.chunk_id = r.chunk_id
			WHERE cp.sandbox_id = ?
		)`,
		sb.ID,
	).Scan(&uniqueBytes); err != nil {
		return SandboxUsage{}, err
	}
	if err := s.db.DB().QueryRowContext(
		ctx,
		`SELECT COUNT(*) FROM checkpoints WHERE sandbox_id = ? AND status = 'completed'`,
		sb.ID,
	).Scan(&ckptCount); err != nil {
		return SandboxUsage{}, err
	}

	out.CheckpointsUniqueByte = uniqueBytes
	out.CheckpointsCount = ckptCount
	return out, nil
}

// Owner returns aggregated storage usage for ownerID, computing checkpoints_unique_bytes
// from unique chunk IDs and detecting drift against BlobStore.Usage.
func (s *Service) Owner(ctx context.Context, ownerID string) (OwnerUsage, error) {
	ownerID = strings.TrimSpace(ownerID)
	if err := keys.ValidateOwnerID(ownerID); err != nil {
		return OwnerUsage{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}

	out := OwnerUsage{
		OwnerID:            ownerID,
		SharedBaseExcluded: true,
		LastMeasuredAt:     time.Now().UTC(),
	}

	sbs, err := s.sandboxes.List(ctx, sandbox.ListFilter{OwnerID: ownerID})
	if err != nil {
		return OwnerUsage{}, err
	}
	out.SandboxCount = len(sbs)
	out.Sandboxes = make([]SandboxUsage, 0, len(sbs))
	for _, sb := range sbs {
		if sb.State == sandbox.StateDeleted {
			continue
		}
		su, sErr := s.Sandbox(ctx, sb.ID)
		if sErr == nil {
			out.Sandboxes = append(out.Sandboxes, su)
			out.DiskLimitBytes += su.DiskLimitBytes
			if sb.State != sandbox.StateCold {
				out.HomeBytes += su.HomeBytes
				out.SystemDiffBytes += su.SystemDiffBytes
			}
		}
	}

	err = s.db.Tx(ctx, func(tx *sql.Tx) error {
		if qErr := tx.QueryRowContext(
			ctx,
			`SELECT COALESCE(SUM(sz), 0) FROM (
				SELECT DISTINCT r.chunk_id, COALESCE(NULLIF(c.size_bytes, 0), r.size_bytes) AS sz
				FROM chunk_refs r
				JOIN checkpoints cp ON cp.id = r.checkpoint_id
				LEFT JOIN chunks c ON c.owner_id = r.owner_id AND c.chunk_id = r.chunk_id
				WHERE r.owner_id = ?
			)`,
			ownerID,
		).Scan(&out.CheckpointsUniqueBytes); qErr != nil {
			return qErr
		}

		if qErr := tx.QueryRowContext(
			ctx,
			`SELECT COALESCE(SUM(c.size_bytes), 0)
			 FROM chunks c
			 WHERE c.owner_id = ?
			   AND NOT EXISTS (SELECT 1 FROM chunk_refs r WHERE r.owner_id = c.owner_id AND r.chunk_id = c.chunk_id)`,
			ownerID,
		).Scan(&out.CheckpointsUnreferencedBytes); qErr != nil {
			return qErr
		}

		if qErr := tx.QueryRowContext(
			ctx,
			`SELECT COALESCE(SUM(size_bytes), 0) FROM chunks WHERE owner_id = ?`,
			ownerID,
		).Scan(&out.DBTrackedChunkBytes); qErr != nil {
			return qErr
		}
		return nil
	})
	if err != nil {
		return OwnerUsage{}, err
	}

	if s.blobs != nil {
		storeBytes, uErr := s.blobs.Usage(ctx, ownerID)
		if uErr == nil {
			out.BlobStoreUsageBytes = storeBytes
			diff := int64(math.Abs(float64(storeBytes - out.DBTrackedChunkBytes)))
			out.DriftBytes = diff
			pctLimit := int64(float64(max(storeBytes, out.DBTrackedChunkBytes)) * s.driftThresholdPct)
			effectiveThresh := max(s.driftThresholdBytes, pctLimit)
			if diff > effectiveThresh {
				out.DriftDetected = true
				if s.bus != nil {
					payload, _ := json.Marshal(map[string]any{
						"owner_id":               ownerID,
						"blobstore_usage_bytes":  storeBytes,
						"db_tracked_chunk_bytes": out.DBTrackedChunkBytes,
						"drift_bytes":            diff,
						"threshold_bytes":        effectiveThresh,
					})
					_, _ = s.bus.Publish(context.WithoutCancel(ctx), events.Event{
						Type:    events.EventUsageDriftDetected,
						OwnerID: ownerID,
						Payload: payload,
					})
				}
			}
		}
	}

	return out, nil
}

func uint64ToInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}
