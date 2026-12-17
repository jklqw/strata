package gc

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/jklqw/strata/internal/blobstore"
	"github.com/jklqw/strata/internal/events"
	"github.com/jklqw/strata/internal/keys"
	"github.com/jklqw/strata/internal/store"
)

const (
	// DefaultGrace is the default unreferenced tombstone retention period (§10.5).
	DefaultGrace = 24 * time.Hour
	// MinGraceFloor enforces a hard non-zero safety window so misconfiguration cannot drop to 0.
	MinGraceFloor = 10 * time.Minute
	// DefaultMinReferencedFraction is the default sanity-brake minimum referenced ratio.
	DefaultMinReferencedFraction = 0.10
	// DefaultMinStoreForFractionBrake avoids tripping the fraction brake on tiny stores (< 10 blobs).
	DefaultMinStoreForFractionBrake = 10
	// DefaultBatchSize bounds the number of blobs re-verified and swept per batch.
	DefaultBatchSize = 64
	// DefaultMaxDeletesPerSec bounds BlobStore delete rate during sweep.
	DefaultMaxDeletesPerSec = 200
	// MinUnknownPurgeAge enforces a mandatory 7-day observation period before unknown-provenance
	// store blobs may be purged even with explicit unknown_purge + force.
	MinUnknownPurgeAge  = 7 * 24 * time.Hour
	maxUnknownSampleIDs = 20
	listPageLimit       = 1000
)

var (
	// ErrInvalidRequest indicates invalid GC request parameters.
	ErrInvalidRequest = errors.New("gc: invalid request")
	// ErrSanityBrake indicates GC refused to sweep because DB/store invariants failed sanity checks.
	ErrSanityBrake = errors.New("gc: sanity brake triggered")
	// ErrAborted indicates GC aborted safely before or mid-sweep (e.g. concurrent generation change).
	ErrAborted = errors.New("gc: sweep aborted")
)

// Options configures the mark-and-sweep chunk GC Service.
type Options struct {
	DB                        *store.Store
	BlobStore                 blobstore.BlobStore
	OwnerLocks                *OwnerLocks
	Bus                       *events.Bus
	Grace                     time.Duration
	MinReferencedFraction     float64
	MinStoreForFractionBrake  int
	BatchSize                 int
	MaxDeletesPerSec          int
	Logger                    *slog.Logger
	Now                       func() time.Time
	FaultHook                 func(phase, ownerID string) error
	DisableGraceFloorForTests bool // unused; kept false in production
}

// RunRequest configures POST /v1/gc.
type RunRequest struct {
	OwnerID      string `json:"owner_id,omitempty"`
	DryRun       bool   `json:"dry_run,omitempty"`
	Force        bool   `json:"force,omitempty"`
	UnknownPurge bool   `json:"unknown_purge,omitempty"`
	Actor        string `json:"actor,omitempty"`
}

// UnknownBlobsSummary describes store blobs with no daemon upload provenance row in chunks.
type UnknownBlobsSummary struct {
	Count     int      `json:"count"`
	Bytes     int64    `json:"bytes"`
	SampleIDs []string `json:"sample_ids,omitempty"`
}

// OwnerReport summarizes mark-and-sweep GC results for one owner.
type OwnerReport struct {
	OwnerID              string              `json:"owner_id"`
	ReferencedChunks     int                 `json:"referenced_chunks"`
	StoreBlobs           int                 `json:"store_blobs"`
	TombstonedNew        int                 `json:"tombstoned_new"`
	PendingGraceCount    int                 `json:"pending_grace_count"`
	EligibleCount        int                 `json:"eligible_count"`
	DeletedCount         int                 `json:"deleted_count"`
	FreedBytes           int64               `json:"freed_bytes"`
	WouldDeleteCount     int                 `json:"would_delete_count"`
	WouldFreeBytes       int64               `json:"would_free_bytes"`
	WouldDeleteIDs       []string            `json:"would_delete_ids,omitempty"`
	UnknownBlobs         UnknownBlobsSummary `json:"unknown_blobs"`
	Aborted              bool                `json:"aborted,omitempty"`
	AbortReason          string              `json:"abort_reason,omitempty"`
	SanityBrakeTriggered bool                `json:"sanity_brake_triggered,omitempty"`
}

// Report aggregates mark-and-sweep results across all targeted owners.
type Report struct {
	RunID             string              `json:"run_id"`
	DryRun            bool                `json:"dry_run"`
	Force             bool                `json:"force"`
	UnknownPurge      bool                `json:"unknown_purge,omitempty"`
	GraceSeconds      int64               `json:"grace_seconds"`
	TotalDeleted      int                 `json:"total_deleted"`
	TotalFreedBytes   int64               `json:"total_freed_bytes"`
	TotalWouldDelete  int                 `json:"total_would_delete"`
	TotalWouldFree    int64               `json:"total_would_free_bytes"`
	TotalPendingGrace int                 `json:"total_pending_grace"`
	UnknownBlobs      UnknownBlobsSummary `json:"unknown_blobs"`
	Owners            []OwnerReport       `json:"owners"`
}

// Service implements two-pass tombstone mark-and-sweep chunk GC.
type Service struct {
	db                    *store.Store
	blobs                 blobstore.BlobStore
	ownerLocks            *OwnerLocks
	bus                   *events.Bus
	grace                 time.Duration
	minReferencedFraction float64
	minFractionStore      int
	batchSize             int
	maxDeletesPerSec      int
	logger                *slog.Logger
	now                   func() time.Time
	faultHook             func(phase, ownerID string) error
}

// NewService constructs a validated chunk GC Service.
func NewService(opts Options) (*Service, error) {
	if opts.DB == nil || opts.BlobStore == nil {
		return nil, fmt.Errorf("%w: db and blobstore are required", ErrInvalidRequest)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	grace := opts.Grace
	if grace <= 0 {
		grace = DefaultGrace
	}
	if grace < MinGraceFloor {
		logger.Warn("configured gc.grace below minimum floor; clamping to floor",
			slog.Duration("configured", grace),
			slog.Duration("enforced", MinGraceFloor),
		)
		grace = MinGraceFloor
	}

	minFrac := opts.MinReferencedFraction
	if minFrac <= 0 {
		minFrac = DefaultMinReferencedFraction
	}
	minStore := opts.MinStoreForFractionBrake
	if minStore <= 0 {
		minStore = DefaultMinStoreForFractionBrake
	}
	batchSize := opts.BatchSize
	if batchSize <= 0 {
		batchSize = DefaultBatchSize
	}
	maxDel := opts.MaxDeletesPerSec
	if maxDel <= 0 {
		maxDel = DefaultMaxDeletesPerSec
	}
	locks := opts.OwnerLocks
	if locks == nil {
		locks = NewOwnerLocks()
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Service{
		db:                    opts.DB,
		blobs:                 opts.BlobStore,
		ownerLocks:            locks,
		bus:                   opts.Bus,
		grace:                 grace,
		minReferencedFraction: minFrac,
		minFractionStore:      minStore,
		batchSize:             batchSize,
		maxDeletesPerSec:      maxDel,
		logger:                logger,
		now:                   nowFn,
		faultHook:             opts.FaultHook,
	}, nil
}

// EffectiveGrace returns the enforced GC grace period (always >= MinGraceFloor).
func (s *Service) EffectiveGrace() time.Duration {
	return s.grace
}

// Run executes mark-and-sweep GC for req.OwnerID or all known owners.
func (s *Service) Run(ctx context.Context, req RunRequest) (Report, error) {
	req.OwnerID = strings.TrimSpace(req.OwnerID)
	req.Actor = strings.TrimSpace(req.Actor)
	if req.Actor == "" {
		req.Actor = "api"
	}
	if req.UnknownPurge && !req.Force {
		return Report{}, fmt.Errorf("%w: unknown_purge requires force=true", ErrInvalidRequest)
	}

	var owners []string
	if req.OwnerID != "" {
		if err := keys.ValidateOwnerID(req.OwnerID); err != nil {
			return Report{}, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
		}
		owners = []string{req.OwnerID}
	} else {
		var err error
		owners, err = s.discoverOwners(ctx)
		if err != nil {
			return Report{}, err
		}
	}

	runID := newGCRunID()
	nowNs := s.now().UTC().UnixNano()
	_, _ = s.db.DB().ExecContext(
		ctx,
		`INSERT INTO gc_runs (id, owner_id, dry_run, force, phase, started_at) VALUES (?, ?, ?, ?, 'running', ?)`,
		runID, req.OwnerID, boolToInt(req.DryRun), boolToInt(req.Force), nowNs,
	)

	rep := Report{
		RunID:        runID,
		DryRun:       req.DryRun,
		Force:        req.Force,
		UnknownPurge: req.UnknownPurge,
		GraceSeconds: int64(s.grace.Seconds()),
		Owners:       make([]OwnerReport, 0, len(owners)),
	}

	var singleErr error
	for _, ownerID := range owners {
		if ctx.Err() != nil {
			singleErr = ctx.Err()
			break
		}
		oRep, err := s.runOwnerGC(ctx, runID, ownerID, req)
		rep.Owners = append(rep.Owners, oRep)
		rep.TotalDeleted += oRep.DeletedCount
		rep.TotalFreedBytes += oRep.FreedBytes
		rep.TotalWouldDelete += oRep.WouldDeleteCount
		rep.TotalWouldFree += oRep.WouldFreeBytes
		rep.TotalPendingGrace += oRep.PendingGraceCount
		rep.UnknownBlobs.Count += oRep.UnknownBlobs.Count
		rep.UnknownBlobs.Bytes += oRep.UnknownBlobs.Bytes
		for _, sid := range oRep.UnknownBlobs.SampleIDs {
			if len(rep.UnknownBlobs.SampleIDs) >= maxUnknownSampleIDs {
				break
			}
			rep.UnknownBlobs.SampleIDs = append(rep.UnknownBlobs.SampleIDs, sid)
		}
		if err != nil && req.OwnerID != "" {
			singleErr = err
		}
	}

	phase := "completed"
	errMsg := ""
	if singleErr != nil {
		phase = "aborted"
		errMsg = singleErr.Error()
	}
	_, _ = s.db.DB().ExecContext(
		context.WithoutCancel(ctx),
		`UPDATE gc_runs SET phase = ?, deleted_count = ?, freed_bytes = ?, pending_grace = ?, error_msg = ?, finished_at = ? WHERE id = ?`,
		phase, rep.TotalDeleted, rep.TotalFreedBytes, rep.TotalPendingGrace, errMsg, s.now().UTC().UnixNano(), runID,
	)
	return rep, singleErr
}

type sweepCandidate struct {
	id        string
	sizeBytes int64
}

func (s *Service) runOwnerGC(ctx context.Context, runID, ownerID string, req RunRequest) (OwnerReport, error) {
	oRep := OwnerReport{OwnerID: ownerID}
	s.emitEvent(ctx, events.EventGCStarted, ownerID, runID, map[string]any{
		"owner_id": ownerID,
		"dry_run":  req.DryRun,
		"force":    req.Force,
	})

	unlockOwner := s.ownerLocks.LockOwner(ownerID)
	defer unlockOwner()

	startGen, err := s.readOwnerGeneration(ctx, ownerID)
	if err != nil {
		return s.abortOwner(ctx, runID, oRep, "read_generation_failed", err)
	}

	// Pass 1 (Mark): gather DB referenced set and list BlobStore for this owner only.
	referenced, orphanRefs, err := s.loadReferencedSet(ctx, ownerID)
	if err != nil {
		return s.abortOwner(ctx, runID, oRep, "mark_db_error", err)
	}
	oRep.ReferencedChunks = len(referenced)

	storeSet, err := s.listOwnerStoreBlobs(ctx, ownerID)
	if err != nil {
		return s.abortOwner(ctx, runID, oRep, "mark_store_list_error", err)
	}
	oRep.StoreBlobs = len(storeSet)

	// Classify unknown-provenance store blobs (present in store, absent from daemon's chunks table
	// and not in referenced checkpoints/in-flight runs) BEFORE sanity brakes so callers and events
	// always see accurate unknown_blobs telemetry.
	unknownSummary, unknownSizes, err := s.classifyUnknownBlobs(ctx, ownerID, referenced, storeSet)
	if err != nil {
		return s.abortOwner(ctx, runID, oRep, "mark_unknown_inspect_error", err)
	}
	oRep.UnknownBlobs = unknownSummary

	// DB-vs-Store consistency check: any referenced chunk missing from store?
	missingRefCount := 0
	for id := range referenced {
		if _, ok := storeSet[id]; !ok {
			missingRefCount++
		}
	}

	// Sanity brake checks before mutating or deleting anything.
	var brakeReasons []string
	if missingRefCount > 0 {
		brakeReasons = append(brakeReasons, fmt.Sprintf("referenced_chunks_missing_in_store:%d", missingRefCount))
	}
	if orphanRefs > 0 {
		brakeReasons = append(brakeReasons, fmt.Sprintf("orphan_chunk_refs_in_db:%d", orphanRefs))
	}
	if len(storeSet) > 0 && len(referenced) == 0 {
		brakeReasons = append(brakeReasons, "empty_referenced_set")
	} else if len(storeSet) >= s.minFractionStore && len(storeSet) > 0 && s.minReferencedFraction > 0 {
		ratio := float64(len(referenced)) / float64(len(storeSet))
		if ratio < s.minReferencedFraction {
			brakeReasons = append(brakeReasons, fmt.Sprintf("referenced_fraction_%.4f_below_%.4f", ratio, s.minReferencedFraction))
		}
	}

	if len(brakeReasons) > 0 {
		oRep.SanityBrakeTriggered = true
		if !req.Force {
			reason := strings.Join(brakeReasons, ";")
			return s.abortOwner(ctx, runID, oRep, reason, fmt.Errorf("%w: %s", ErrSanityBrake, reason))
		}
		if aErr := s.recordForceGCAudit(ctx, ownerID, req.Actor, brakeReasons); aErr != nil {
			return s.abortOwner(ctx, runID, oRep, "audit_force_failed", aErr)
		}
	}

	// Update two-pass tombstones for known provenance blobs in chunks, and track unknown_blobs separately.
	// Unknown blobs are NEVER inserted into chunks and NEVER become eligible for normal GC deletion.
	now := s.now().UTC()
	nowNs := now.UnixNano()
	graceNs := s.grace.Nanoseconds()
	unknownPurgeAgeNs := MinUnknownPurgeAge.Nanoseconds()

	var candidates []sweepCandidate
	var unknownCandidates []sweepCandidate
	var staleDBIDs []string
	var staleUnknownIDs []string
	if err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		existing := make(map[string]struct {
			size      int64
			firstUnrf sql.NullInt64
		})
		rows, qErr := tx.QueryContext(ctx, `SELECT chunk_id, size_bytes, first_unreferenced_at FROM chunks WHERE owner_id = ?`, ownerID)
		if qErr != nil {
			return qErr
		}
		for rows.Next() {
			var cid string
			var sz int64
			var fu sql.NullInt64
			if sErr := rows.Scan(&cid, &sz, &fu); sErr != nil {
				_ = rows.Close()
				return sErr
			}
			existing[cid] = struct {
				size      int64
				firstUnrf sql.NullInt64
			}{size: sz, firstUnrf: fu}
		}
		if rErr := rows.Err(); rErr != nil {
			_ = rows.Close()
			return rErr
		}
		_ = rows.Close()

		existingUnknown := make(map[string]struct {
			size      int64
			firstSeen int64
		})
		uRows, uErr := tx.QueryContext(ctx, `SELECT blob_id, size_bytes, first_seen_unknown_at FROM unknown_blobs WHERE owner_id = ?`, ownerID)
		if uErr != nil {
			return uErr
		}
		for uRows.Next() {
			var bid string
			var sz, fs int64
			if sErr := uRows.Scan(&bid, &sz, &fs); sErr != nil {
				_ = uRows.Close()
				return sErr
			}
			existingUnknown[bid] = struct {
				size      int64
				firstSeen int64
			}{size: sz, firstSeen: fs}
		}
		if rErr := uRows.Err(); rErr != nil {
			_ = uRows.Close()
			return rErr
		}
		_ = uRows.Close()

		// Clear tombstones for referenced chunks, and clear any stale unknown_blobs mark for known/referenced blobs.
		clrStmt, pErr := tx.PrepareContext(ctx, `UPDATE chunks SET first_unreferenced_at = NULL, last_seen_at = ? WHERE owner_id = ? AND chunk_id = ? AND first_unreferenced_at IS NOT NULL`)
		if pErr != nil {
			return pErr
		}
		defer func() { _ = clrStmt.Close() }()
		for id := range referenced {
			if rec, ok := existing[id]; ok && rec.firstUnrf.Valid {
				if _, eErr := clrStmt.ExecContext(ctx, nowNs, ownerID, id); eErr != nil {
					return eErr
				}
			}
		}

		tombStmt, pErr := tx.PrepareContext(ctx, `UPDATE chunks SET first_unreferenced_at = ? WHERE owner_id = ? AND chunk_id = ? AND first_unreferenced_at IS NULL`)
		if pErr != nil {
			return pErr
		}
		defer func() { _ = tombStmt.Close() }()

		uInsStmt, pErr := tx.PrepareContext(ctx, `INSERT INTO unknown_blobs (owner_id, blob_id, size_bytes, first_seen_unknown_at, last_seen_at) VALUES (?, ?, ?, ?, ?)`)
		if pErr != nil {
			return pErr
		}
		defer func() { _ = uInsStmt.Close() }()

		uUpdStmt, pErr := tx.PrepareContext(ctx, `UPDATE unknown_blobs SET last_seen_at = ?, size_bytes = CASE WHEN size_bytes <= 0 THEN ? ELSE size_bytes END WHERE owner_id = ? AND blob_id = ?`)
		if pErr != nil {
			return pErr
		}
		defer func() { _ = uUpdStmt.Close() }()

		for id := range storeSet {
			if _, isRef := referenced[id]; isRef {
				continue
			}
			rec, known := existing[id]
			if !known {
				// Unknown provenance: record first_seen_unknown_at without adding to chunks or tombstoning.
				sz := unknownSizes[id]
				uRec, seenUnknown := existingUnknown[id]
				firstSeen := nowNs
				if !seenUnknown {
					if _, iErr := uInsStmt.ExecContext(ctx, ownerID, id, sz, nowNs, nowNs); iErr != nil {
						return iErr
					}
				} else {
					firstSeen = uRec.firstSeen
					if uRec.size > 0 {
						sz = uRec.size
					}
					if _, upErr := uUpdStmt.ExecContext(ctx, nowNs, sz, ownerID, id); upErr != nil {
						return upErr
					}
				}
				if req.UnknownPurge && req.Force && nowNs-firstSeen >= unknownPurgeAgeNs {
					unknownCandidates = append(unknownCandidates, sweepCandidate{id: id, sizeBytes: sz})
				}
				continue
			}
			if !rec.firstUnrf.Valid {
				if _, tErr := tombStmt.ExecContext(ctx, nowNs, ownerID, id); tErr != nil {
					return tErr
				}
				oRep.TombstonedNew++
				oRep.PendingGraceCount++
				continue
			}
			if nowNs-rec.firstUnrf.Int64 >= graceNs {
				candidates = append(candidates, sweepCandidate{id: id, sizeBytes: rec.size})
			} else {
				oRep.PendingGraceCount++
			}
		}

		for id := range existing {
			if _, inStore := storeSet[id]; !inStore {
				if _, isRef := referenced[id]; !isRef {
					staleDBIDs = append(staleDBIDs, id)
				}
			}
		}
		for id := range existingUnknown {
			_, inStore := storeSet[id]
			_, isRef := referenced[id]
			_, known := existing[id]
			if !inStore || isRef || known {
				staleUnknownIDs = append(staleUnknownIDs, id)
			}
		}
		return nil
	}); err != nil {
		return s.abortOwner(ctx, runID, oRep, "tombstone_tx_failed", err)
	}

	sort.Slice(candidates, func(i, j int) bool { return candidates[i].id < candidates[j].id })
	sort.Slice(unknownCandidates, func(i, j int) bool { return unknownCandidates[i].id < unknownCandidates[j].id })
	oRep.EligibleCount = len(candidates)

	if req.DryRun {
		allWould := append([]sweepCandidate(nil), candidates...)
		allWould = append(allWould, unknownCandidates...)
		oRep.WouldDeleteCount = len(allWould)
		for i, c := range allWould {
			oRep.WouldFreeBytes += c.sizeBytes
			if i < 200 {
				oRep.WouldDeleteIDs = append(oRep.WouldDeleteIDs, c.id)
			}
		}
		s.emitEvent(ctx, events.EventGCCompleted, ownerID, runID, map[string]any{
			"owner_id":           ownerID,
			"dry_run":            true,
			"freed_bytes":        0,
			"would_delete_count": oRep.WouldDeleteCount,
			"would_free_bytes":   oRep.WouldFreeBytes,
			"pending_grace":      oRep.PendingGraceCount,
			"unknown_blobs":      oRep.UnknownBlobs,
		})
		return oRep, nil
	}

	// Pass 2 (Sweep): bounded batches, generation re-check, per-ID live reference re-check, rate limit.
	minInterval := time.Second / time.Duration(max(1, s.maxDeletesPerSec))
	var lastDelete time.Time

	for start := 0; start < len(candidates); start += s.batchSize {
		if ctx.Err() != nil {
			return s.abortOwner(ctx, runID, oRep, "context_canceled", ctx.Err())
		}
		curGen, gErr := s.readOwnerGeneration(ctx, ownerID)
		if gErr != nil {
			return s.abortOwner(ctx, runID, oRep, "read_generation_failed", gErr)
		}
		if curGen != startGen {
			return s.abortOwner(ctx, runID, oRep, "generation_changed", fmt.Errorf("%w: owner %s generation changed %d -> %d", ErrAborted, ownerID, startGen, curGen))
		}

		end := min(start+s.batchSize, len(candidates))
		batch := candidates[start:end]

		// Targeted per-batch re-check (O(batch * log refs) instead of reloading the full owner ref set).
		liveRefs, rErr := s.loadBatchReferencedSet(ctx, ownerID, sweepCandidateIDs(batch))
		if rErr != nil {
			return s.abortOwner(ctx, runID, oRep, "recheck_refs_failed", rErr)
		}

		sweptIDs := make([]string, 0, len(batch))
		reRefIDs := make([]string, 0)
		flushKnown := func() {
			if len(sweptIDs) == 0 && len(reRefIDs) == 0 {
				return
			}
			_ = s.flushSweptChunkBatch(ctx, ownerID, sweptIDs, reRefIDs)
		}

		for _, cand := range batch {
			if _, isRef := liveRefs[cand.id]; isRef {
				reRefIDs = append(reRefIDs, cand.id)
				continue
			}

			if !lastDelete.IsZero() && minInterval > 0 {
				if wait := minInterval - time.Since(lastDelete); wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-ctx.Done():
						timer.Stop()
						flushKnown()
						return s.abortOwner(ctx, runID, oRep, "context_canceled", ctx.Err())
					case <-timer.C:
					}
				}
			}
			if s.faultHook != nil {
				if fErr := s.faultHook("gc_sweep", ownerID); fErr != nil {
					flushKnown()
					return s.abortOwner(ctx, runID, oRep, "fault_injected", fErr)
				}
			}

			lastDelete = time.Now()
			if dErr := s.blobs.Delete(ctx, ownerID, cand.id); dErr != nil && !errors.Is(dErr, blobstore.ErrNotFound) {
				flushKnown()
				return s.abortOwner(ctx, runID, oRep, "blobstore_delete_failed", dErr)
			}
			sweptIDs = append(sweptIDs, cand.id)
			oRep.DeletedCount++
			oRep.FreedBytes += cand.sizeBytes
		}
		flushKnown()
	}

	// Explicit unknown-blob purge path (only when unknown_purge=true, force=true, age >= 7d).
	if req.UnknownPurge && req.Force && len(unknownCandidates) > 0 {
		if aErr := s.recordUnknownPurgeAudit(ctx, ownerID, req.Actor, unknownCandidates); aErr != nil {
			return s.abortOwner(ctx, runID, oRep, "audit_unknown_purge_failed", aErr)
		}
		for start := 0; start < len(unknownCandidates); start += s.batchSize {
			if ctx.Err() != nil {
				return s.abortOwner(ctx, runID, oRep, "context_canceled", ctx.Err())
			}
			curGen, gErr := s.readOwnerGeneration(ctx, ownerID)
			if gErr != nil {
				return s.abortOwner(ctx, runID, oRep, "read_generation_failed", gErr)
			}
			if curGen != startGen {
				return s.abortOwner(ctx, runID, oRep, "generation_changed", fmt.Errorf("%w: owner %s generation changed %d -> %d", ErrAborted, ownerID, startGen, curGen))
			}

			end := min(start+s.batchSize, len(unknownCandidates))
			batch := unknownCandidates[start:end]
			liveRefs, rErr := s.loadBatchReferencedSet(ctx, ownerID, sweepCandidateIDs(batch))
			if rErr != nil {
				return s.abortOwner(ctx, runID, oRep, "recheck_refs_failed", rErr)
			}
			sweptUnknown := make([]string, 0, len(batch))
			flushUnknown := func() {
				if len(sweptUnknown) == 0 {
					return
				}
				_ = s.deleteUnknownBatch(ctx, ownerID, sweptUnknown)
			}
			for _, cand := range batch {
				if _, isRef := liveRefs[cand.id]; isRef {
					sweptUnknown = append(sweptUnknown, cand.id)
					continue
				}
				// Also double-check no chunks row appeared before deleting.
				var knownCnt int
				if qErr := s.db.DB().QueryRowContext(ctx, `SELECT COUNT(*) FROM chunks WHERE owner_id = ? AND chunk_id = ?`, ownerID, cand.id).Scan(&knownCnt); qErr == nil && knownCnt > 0 {
					sweptUnknown = append(sweptUnknown, cand.id)
					continue
				}
				if !lastDelete.IsZero() && minInterval > 0 {
					if wait := minInterval - time.Since(lastDelete); wait > 0 {
						timer := time.NewTimer(wait)
						select {
						case <-ctx.Done():
							timer.Stop()
							flushUnknown()
							return s.abortOwner(ctx, runID, oRep, "context_canceled", ctx.Err())
						case <-timer.C:
						}
					}
				}
				if s.faultHook != nil {
					if fErr := s.faultHook("gc_sweep_unknown", ownerID); fErr != nil {
						flushUnknown()
						return s.abortOwner(ctx, runID, oRep, "fault_injected", fErr)
					}
				}
				lastDelete = time.Now()
				if dErr := s.blobs.Delete(ctx, ownerID, cand.id); dErr != nil && !errors.Is(dErr, blobstore.ErrNotFound) {
					flushUnknown()
					return s.abortOwner(ctx, runID, oRep, "blobstore_delete_failed", dErr)
				}
				sweptUnknown = append(sweptUnknown, cand.id)
				oRep.DeletedCount++
				oRep.FreedBytes += cand.sizeBytes
			}
			flushUnknown()
		}
	}

	if len(staleDBIDs) > 0 || len(staleUnknownIDs) > 0 {
		_ = s.db.Tx(ctx, func(tx *sql.Tx) error {
			if len(staleDBIDs) > 0 {
				stmt, pErr := tx.PrepareContext(ctx, `DELETE FROM chunks WHERE owner_id = ? AND chunk_id = ? AND first_unreferenced_at IS NOT NULL`)
				if pErr != nil {
					return pErr
				}
				defer func() { _ = stmt.Close() }()
				for _, id := range staleDBIDs {
					_, _ = stmt.ExecContext(ctx, ownerID, id)
				}
			}
			if len(staleUnknownIDs) > 0 {
				uStmt, pErr := tx.PrepareContext(ctx, `DELETE FROM unknown_blobs WHERE owner_id = ? AND blob_id = ?`)
				if pErr != nil {
					return pErr
				}
				defer func() { _ = uStmt.Close() }()
				for _, id := range staleUnknownIDs {
					_, _ = uStmt.ExecContext(ctx, ownerID, id)
				}
			}
			return nil
		})
	}

	s.emitEvent(ctx, events.EventGCCompleted, ownerID, runID, map[string]any{
		"owner_id":      ownerID,
		"dry_run":       false,
		"deleted_count": oRep.DeletedCount,
		"freed_bytes":   oRep.FreedBytes,
		"pending_grace": oRep.PendingGraceCount,
		"unknown_blobs": oRep.UnknownBlobs,
	})
	return oRep, nil
}

func (s *Service) abortOwner(ctx context.Context, runID string, oRep OwnerReport, reason string, err error) (OwnerReport, error) {
	oRep.Aborted = true
	oRep.AbortReason = reason
	s.emitEvent(context.WithoutCancel(ctx), events.EventGCAborted, oRep.OwnerID, runID, map[string]any{
		"owner_id":      oRep.OwnerID,
		"reason":        reason,
		"error":         err.Error(),
		"freed_bytes":   oRep.FreedBytes,
		"sanity_brake":  oRep.SanityBrakeTriggered,
		"unknown_blobs": oRep.UnknownBlobs,
	})
	return oRep, err
}

func (s *Service) discoverOwners(ctx context.Context) ([]string, error) {
	seen := make(map[string]struct{})
	for _, q := range []string{
		`SELECT id FROM owners`,
		`SELECT DISTINCT owner_id FROM sandboxes`,
		`SELECT DISTINCT owner_id FROM checkpoints`,
		`SELECT DISTINCT owner_id FROM chunks`,
		`SELECT DISTINCT owner_id FROM inflight_run_chunks`,
		`SELECT DISTINCT owner_id FROM unknown_blobs`,
	} {
		rows, err := s.db.DB().QueryContext(ctx, q)
		if err != nil {
			return nil, fmt.Errorf("gc: discover owners: %w", err)
		}
		for rows.Next() {
			var id string
			if sErr := rows.Scan(&id); sErr != nil {
				_ = rows.Close()
				return nil, sErr
			}
			if id != "" {
				seen[id] = struct{}{}
			}
		}
		if rErr := rows.Err(); rErr != nil {
			_ = rows.Close()
			return nil, rErr
		}
		_ = rows.Close()
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

func (s *Service) readOwnerGeneration(ctx context.Context, ownerID string) (int64, error) {
	var gen int64
	err := s.db.DB().QueryRowContext(ctx, `SELECT generation FROM owner_gc_state WHERE owner_id = ?`, ownerID).Scan(&gen)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return gen, err
}

func (s *Service) loadReferencedSet(ctx context.Context, ownerID string) (map[string]int64, int, error) {
	refs := make(map[string]int64)
	var orphanCount int

	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		// 1. All chunk_refs for checkpoints of this owner (completed or deleting).
		rows, qErr := tx.QueryContext(
			ctx,
			`SELECT r.chunk_id, MAX(r.size_bytes)
			 FROM chunk_refs r
			 JOIN checkpoints c ON c.id = r.checkpoint_id
			 WHERE r.owner_id = ?
			 GROUP BY r.chunk_id`,
			ownerID,
		)
		if qErr != nil {
			return qErr
		}
		for rows.Next() {
			var cid string
			var sz int64
			if sErr := rows.Scan(&cid, &sz); sErr != nil {
				_ = rows.Close()
				return sErr
			}
			refs[cid] = sz
		}
		if rErr := rows.Err(); rErr != nil {
			_ = rows.Close()
			return rErr
		}
		_ = rows.Close()

		// 2. Manifest root blobs of any checkpoints of this owner.
		mRows, mErr := tx.QueryContext(ctx, `SELECT manifest_blob_id FROM checkpoints WHERE owner_id = ? AND manifest_blob_id != ''`, ownerID)
		if mErr != nil {
			return mErr
		}
		for mRows.Next() {
			var bid string
			if sErr := mRows.Scan(&bid); sErr != nil {
				_ = mRows.Close()
				return sErr
			}
			if _, ok := refs[bid]; !ok {
				refs[bid] = 0
			}
		}
		if rErr := mRows.Err(); rErr != nil {
			_ = mRows.Close()
			return rErr
		}
		_ = mRows.Close()

		// 3. In-flight chunks for active (queued/running) jobs or non-terminal checkpoint_runs.
		iRows, iErr := tx.QueryContext(
			ctx,
			`SELECT DISTINCT irc.chunk_id, irc.size_bytes
			 FROM inflight_run_chunks irc
			 LEFT JOIN jobs j ON j.id = irc.job_id
			 LEFT JOIN checkpoint_runs cr ON cr.job_id = irc.job_id
			 WHERE irc.owner_id = ?
			   AND (
			     j.status IN ('queued', 'running')
			     OR (j.id IS NULL AND cr.phase NOT IN ('completed', 'failed'))
			   )`,
			ownerID,
		)
		if iErr != nil {
			return iErr
		}
		for iRows.Next() {
			var cid string
			var sz int64
			if sErr := iRows.Scan(&cid, &sz); sErr != nil {
				_ = iRows.Close()
				return sErr
			}
			if _, ok := refs[cid]; !ok {
				refs[cid] = sz
			}
		}
		if rErr := iRows.Err(); rErr != nil {
			_ = iRows.Close()
			return rErr
		}
		_ = iRows.Close()

		// 4. Detect orphan chunk_refs whose checkpoint row is missing.
		if oErr := tx.QueryRowContext(
			ctx,
			`SELECT COUNT(*) FROM chunk_refs r LEFT JOIN checkpoints c ON c.id = r.checkpoint_id WHERE r.owner_id = ? AND c.id IS NULL`,
			ownerID,
		).Scan(&orphanCount); oErr != nil {
			return oErr
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return refs, orphanCount, nil
}

const maxBatchInParams = 256

func sweepCandidateIDs(batch []sweepCandidate) []string {
	ids := make([]string, len(batch))
	for i := range batch {
		ids[i] = batch[i].id
	}
	return ids
}

func sqlPlaceholders(n int) string {
	var b strings.Builder
	b.Grow(max(0, 2*n-1))
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('?')
	}
	return b.String()
}

// loadBatchReferencedSet checks only the candidate IDs in this batch against chunk_refs,
// checkpoint manifest blobs, active inflight_run_chunks, and clone/rebase checkpoint_references.
func (s *Service) loadBatchReferencedSet(ctx context.Context, ownerID string, candidateIDs []string) (map[string]struct{}, error) {
	refs := make(map[string]struct{})
	if len(candidateIDs) == 0 {
		return refs, nil
	}

	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		collectIDs := func(query string, args []any) error {
			rows, qErr := tx.QueryContext(ctx, query, args...)
			if qErr != nil {
				return qErr
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var id string
				if sErr := rows.Scan(&id); sErr != nil {
					return sErr
				}
				refs[id] = struct{}{}
			}
			return rows.Err()
		}

		for start := 0; start < len(candidateIDs); start += maxBatchInParams {
			end := min(start+maxBatchInParams, len(candidateIDs))
			sub := candidateIDs[start:end]
			ph := sqlPlaceholders(len(sub))
			args := make([]any, 0, 1+len(sub))
			args = append(args, ownerID)
			for _, id := range sub {
				args = append(args, id)
			}

			// 1. Live or deleting checkpoints' chunk_refs.
			if err := collectIDs(
				`SELECT DISTINCT r.chunk_id FROM chunk_refs r JOIN checkpoints c ON c.id = r.checkpoint_id WHERE r.owner_id = ? AND r.chunk_id IN (`+ph+`)`,
				args,
			); err != nil {
				return err
			}

			// 2. Checkpoint manifest root blobs.
			if err := collectIDs(
				`SELECT DISTINCT manifest_blob_id FROM checkpoints WHERE owner_id = ? AND manifest_blob_id IN (`+ph+`)`,
				args,
			); err != nil {
				return err
			}

			// 3. Active in-flight run chunks (queued/running jobs or non-terminal checkpoint_runs).
			if err := collectIDs(
				`SELECT DISTINCT irc.chunk_id
				 FROM inflight_run_chunks irc
				 LEFT JOIN jobs j ON j.id = irc.job_id
				 LEFT JOIN checkpoint_runs cr ON cr.job_id = irc.job_id
				 WHERE irc.owner_id = ?
				   AND irc.chunk_id IN (`+ph+`)
				   AND (
				     j.status IN ('queued', 'running')
				     OR (j.id IS NULL AND cr.phase NOT IN ('completed', 'failed'))
				   )`,
				args,
			); err != nil {
				return err
			}

			// 4. Clone/rebase checkpoint_references protecting source checkpoint chunks and manifest roots.
			if err := collectIDs(
				`SELECT DISTINCT r.chunk_id FROM chunk_refs r JOIN checkpoint_references cref ON cref.checkpoint_id = r.checkpoint_id WHERE r.owner_id = ? AND r.chunk_id IN (`+ph+`)`,
				args,
			); err != nil {
				return err
			}
			if err := collectIDs(
				`SELECT DISTINCT c.manifest_blob_id FROM checkpoints c JOIN checkpoint_references cref ON cref.checkpoint_id = c.id WHERE c.owner_id = ? AND c.manifest_blob_id IN (`+ph+`)`,
				args,
			); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return refs, nil
}

func (s *Service) flushSweptChunkBatch(ctx context.Context, ownerID string, sweptIDs, reRefIDs []string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		for start := 0; start < len(sweptIDs); start += maxBatchInParams {
			sub := sweptIDs[start:min(start+maxBatchInParams, len(sweptIDs))]
			ph := sqlPlaceholders(len(sub))
			args := make([]any, 0, 1+len(sub))
			args = append(args, ownerID)
			for _, id := range sub {
				args = append(args, id)
			}
			delQ := `DELETE FROM chunks WHERE owner_id = ? AND first_unreferenced_at IS NOT NULL AND chunk_id IN (` + ph + `)` // #nosec G202 -- static '?' placeholders only
			if _, err := tx.ExecContext(ctx, delQ, args...); err != nil {
				return err
			}
		}
		for start := 0; start < len(reRefIDs); start += maxBatchInParams {
			sub := reRefIDs[start:min(start+maxBatchInParams, len(reRefIDs))]
			ph := sqlPlaceholders(len(sub))
			args := make([]any, 0, 1+len(sub))
			args = append(args, ownerID)
			for _, id := range sub {
				args = append(args, id)
			}
			updQ := `UPDATE chunks SET first_unreferenced_at = NULL WHERE owner_id = ? AND chunk_id IN (` + ph + `)` // #nosec G202 -- static '?' placeholders only
			if _, err := tx.ExecContext(ctx, updQ, args...); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) deleteUnknownBatch(ctx context.Context, ownerID string, ids []string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		for start := 0; start < len(ids); start += maxBatchInParams {
			sub := ids[start:min(start+maxBatchInParams, len(ids))]
			ph := sqlPlaceholders(len(sub))
			args := make([]any, 0, 1+len(sub))
			args = append(args, ownerID)
			for _, id := range sub {
				args = append(args, id)
			}
			delQ := `DELETE FROM unknown_blobs WHERE owner_id = ? AND blob_id IN (` + ph + `)` // #nosec G202 -- static '?' placeholders only
			if _, err := tx.ExecContext(ctx, delQ, args...); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) listOwnerStoreBlobs(ctx context.Context, ownerID string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	cursor := ""
	for {
		ids, next, err := s.blobs.List(ctx, ownerID, "", cursor)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			out[id] = struct{}{}
		}
		if next == "" {
			break
		}
		cursor = next
	}
	return out, nil
}

type blobStatProvider interface {
	Stat(ctx context.Context, owner, id string) (int64, error)
}

func (s *Service) classifyUnknownBlobs(
	ctx context.Context,
	ownerID string,
	referenced map[string]int64,
	storeSet map[string]struct{},
) (UnknownBlobsSummary, map[string]int64, error) {
	knownSet := make(map[string]struct{})
	rows, err := s.db.DB().QueryContext(ctx, `SELECT chunk_id FROM chunks WHERE owner_id = ?`, ownerID)
	if err != nil {
		return UnknownBlobsSummary{}, nil, fmt.Errorf("gc: query known chunks: %w", err)
	}
	for rows.Next() {
		var cid string
		if sErr := rows.Scan(&cid); sErr != nil {
			_ = rows.Close()
			return UnknownBlobsSummary{}, nil, sErr
		}
		knownSet[cid] = struct{}{}
	}
	if rErr := rows.Err(); rErr != nil {
		_ = rows.Close()
		return UnknownBlobsSummary{}, nil, rErr
	}
	_ = rows.Close()

	cachedSizes := make(map[string]int64)
	uRows, uErr := s.db.DB().QueryContext(ctx, `SELECT blob_id, size_bytes FROM unknown_blobs WHERE owner_id = ?`, ownerID)
	if uErr != nil {
		return UnknownBlobsSummary{}, nil, fmt.Errorf("gc: query unknown blobs: %w", uErr)
	}
	for uRows.Next() {
		var bid string
		var sz int64
		if sErr := uRows.Scan(&bid, &sz); sErr != nil {
			_ = uRows.Close()
			return UnknownBlobsSummary{}, nil, sErr
		}
		cachedSizes[bid] = sz
	}
	if rErr := uRows.Err(); rErr != nil {
		_ = uRows.Close()
		return UnknownBlobsSummary{}, nil, rErr
	}
	_ = uRows.Close()

	var unknownIDs []string
	for id := range storeSet {
		if _, isRef := referenced[id]; isRef {
			continue
		}
		if _, isKnown := knownSet[id]; isKnown {
			continue
		}
		unknownIDs = append(unknownIDs, id)
	}
	sort.Strings(unknownIDs)

	var sum UnknownBlobsSummary
	sizes := make(map[string]int64, len(unknownIDs))
	for i, id := range unknownIDs {
		sz, ok := cachedSizes[id]
		if !ok || sz <= 0 {
			sz = s.measureStoreBlobSize(ctx, ownerID, id)
		}
		sizes[id] = sz
		sum.Count++
		sum.Bytes += sz
		if i < maxUnknownSampleIDs {
			sum.SampleIDs = append(sum.SampleIDs, id)
		}
	}
	return sum, sizes, nil
}

func (s *Service) measureStoreBlobSize(ctx context.Context, ownerID, blobID string) int64 {
	if statter, ok := s.blobs.(blobStatProvider); ok {
		if sz, err := statter.Stat(ctx, ownerID, blobID); err == nil && sz >= 0 {
			return sz
		}
	}
	rc, err := s.blobs.Get(ctx, ownerID, blobID)
	if err != nil {
		return 0
	}
	defer func() { _ = rc.Close() }()
	n, _ := io.Copy(io.Discard, io.LimitReader(rc, blobstore.MaxBlobSizeBytes+1))
	if n > blobstore.MaxBlobSizeBytes {
		return blobstore.MaxBlobSizeBytes
	}
	return n
}

func (s *Service) recordUnknownPurgeAudit(ctx context.Context, ownerID, actor string, cands []sweepCandidate) error {
	var totalBytes int64
	sample := make([]string, 0, min(len(cands), maxUnknownSampleIDs))
	for i, c := range cands {
		totalBytes += c.sizeBytes
		if i < maxUnknownSampleIDs {
			sample = append(sample, c.id)
		}
	}
	details, _ := json.Marshal(map[string]any{
		"unknown_count": len(cands),
		"total_bytes":   totalBytes,
		"min_age_days":  7,
		"sample_ids":    sample,
	})
	_, err := s.db.DB().ExecContext(
		ctx,
		`INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
		 VALUES (?, ?, '', 'gc.purge_unknown', ?, 'purged', ?, ?)`,
		actor, ownerID, "owner/"+ownerID, string(details), s.now().UTC().UnixNano(),
	)
	return err
}

func (s *Service) recordForceGCAudit(ctx context.Context, ownerID, actor string, reasons []string) error {
	details, _ := json.Marshal(map[string]any{"reasons": reasons})
	_, err := s.db.DB().ExecContext(
		ctx,
		`INSERT INTO audit (actor, owner_id, sandbox_id, action, resource, outcome, details_json, created_at)
		 VALUES (?, ?, '', 'gc.force_sweep', ?, 'forced', ?, ?)`,
		actor, ownerID, "owner/"+ownerID, string(details), s.now().UTC().UnixNano(),
	)
	return err
}

func (s *Service) emitEvent(ctx context.Context, evType, ownerID, jobID string, payload map[string]any) {
	if s.bus == nil {
		return
	}
	raw, _ := json.Marshal(payload)
	_, _ = s.bus.Publish(context.WithoutCancel(ctx), events.Event{
		Type:    evType,
		OwnerID: ownerID,
		JobID:   jobID,
		Payload: raw,
	})
}

func newGCRunID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "gc_" + hex.EncodeToString(b[:])
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
