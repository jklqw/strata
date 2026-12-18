# Strata Garbage Collection & Storage Usage (`internal/gc`, `internal/usage`)

Strata decouples fast checkpoint metadata deletion (`S057`) from asynchronous, crash-safe chunk reclamation (`S058`). Neither `DELETE /checkpoints/{cid}` nor automatic retention pruning ever deletes blobs directly from `BlobStore`.

---

## 1. Chunk Provenance & Tracking Tables

- **`chunks`:** Tracks every blob uploaded by this daemon (`owner_id`, `chunk_id`, stored `size_bytes`, `first_seen_at`, `last_seen_at`, `first_unreferenced_at`).
- **`chunk_refs`:** Maps `(owner_id, chunk_id, checkpoint_id)` for every committed checkpoint's data chunks and manifest root/chunks.
- **`inflight_run_chunks`:** Records `(job_id, owner_id, chunk_id)` **before** a checkpoint, clone, or rebase job commits its `checkpoints` rows, protecting newly uploaded or reused blobs until the job finishes or crash `Reconcile` confirms the run dead.
- **`checkpoint_references`:** Prevents deletion/pruning of source checkpoints while referenced by dependent operations (e.g., clone/rebase jobs).
- **`owner_gc_state`:** Per-owner monotonic `generation` counter incremented inside every checkpoint/clone/rebase commit transaction.
- **`unknown_blobs`:** Tracks blobs present in `BlobStore` with **no** provenance row in `chunks` (`first_seen_unknown_at`, `last_seen_at`, `size_bytes`).

---

## 2. Two-Pass Tombstone Mark & Sweep

Because the minimal `BlobStore` contract (`List` returning chunk IDs only) intentionally carries no object mtimes, GC tracks age locally using a two-pass scheme:

1. **Per-owner coordination lock (`gc.OwnerLocks`):** GC acquires exclusive `LockOwner(ownerID)` while mark-and-sweep runs; `checkpoint`, `restore`, `clone`, `diff`, `rebase`, and `retention` hold shared `RLockOwner(ownerID)`. A slow store list or sweep on Owner A never stalls Owner B.
2. **Pass 1 (Mark & Tombstone):**
   - Loads `owner_gc_state.generation` and queries the live referenced set (`chunk_refs` for non-deleted checkpoints, `checkpoints.manifest_blob_id`, active `inflight_run_chunks`, and `checkpoint_references`).
   - Checks every referenced ID against `BlobStore.Check` (missing referenced chunk triggers a **sanity brake** immediately).
   - Paginates `BlobStore.List` (`cursor` pagination, bounded memory):
     - **Referenced chunks:** `first_unreferenced_at` cleared (`NULL`) in `chunks`.
     - **Known-provenance (`chunks` row present) & unreferenced:** if `first_unreferenced_at IS NULL`, stamps `first_unreferenced_at = now` (Pass 1 tombstone); if already set and `now - first_unreferenced_at >= gc.grace` (enforced floor `MinGraceFloor = 1h`, default `24h`), queues as sweep candidate.
     - **No `chunks` provenance row:** **never tombstoned or auto-deleted.** Stamped into `unknown_blobs` with `first_seen_unknown_at` (preserved if present) and reported in `GCReport.Owners[].UnknownBlobs`.
3. **Sanity Brakes (Fail Closed):** Before deleting a single blob, GC aborts (`ErrSanityBrake`, emitting `gc.aborted`) unless an explicit `force: true` override is audited whenever:
   - Any referenced chunk is missing in `BlobStore`; or
   - Referenced set is empty while store holds blobs (`MinStoreForFractionBrake`); or
   - Referenced ratio falls below `gc.min_referenced_fraction` (default `0.10`).
4. **Pass 2 (Sweep in Bounded Batches):**
   - Sweeps candidates in batches of `gc.batch_size` (default `64`), rate-limited by `gc.max_deletes_per_sec` (default `200/s`).
   - Immediately before deleting each batch, re-checks `owner_gc_state.generation` (aborts cleanly on concurrent mutation) and executes **targeted `IN (...)` batch queries** across `chunk_refs`, `checkpoints.manifest_blob_id`, `inflight_run_chunks`, and `checkpoint_references` (`O(batch_size)` rather than reloading the entire owner refset).
   - Any `FaultHook` error or mark-phase failure halts deletion safely; unreferenced rows remain cleanly tombstoned for the next pass.

### Protecting Unknown-Provenance Blobs (`--purge-unknown`)

Blobs missing a `chunks` row may come from an older SQLite backup restore or a shared/newer writer. Automatic GC and `--force` alone **never** delete `unknown_blobs`. Reclaiming them requires ALL of:
1. Explicit `unknown_purge: true` AND `force: true` (`strata gc --purge-unknown --force`);
2. Minimum observation window **`now - first_seen_unknown_at >= 7 days`**;
3. Targeted re-verification confirming the blob is still unreferenced across all live tables; and
4. An immutable `audit` record (`action = 'gc.purge_unknown'`).

---

## 3. Per-Owner & Per-Sandbox Usage Accounting (`internal/usage`)

- `GET /v1/owners/{owner}/usage` and `GET /v1/sandboxes/{id}/usage` (`strata usage`) compute:
  - `home_bytes` and `system_diff_bytes` from local sandbox accounting / quota usage (excluding shared read-only base & toolchain layers);
  - `checkpoints_unique_bytes` from `COUNT(DISTINCT chunk_id)` stored sizes in `chunk_refs`/`chunks` for that owner or sandbox.
- For owners, Strata compares local `chunks` stored sum against `BlobStore.Usage(ctx, ownerID)` and publishes a drift event whenever the discrepancy exceeds configured thresholds (`DriftThresholdBytes` / `DriftThresholdPct`).

---

## 4. API, CLI & Events

- **API:** `POST /v1/gc` (`{owner_id, dry_run, force, unknown_purge}`), `GET /v1/owners/{owner}/usage`, `GET /v1/sandboxes/{id}/usage`.
- **CLI:** `strata gc [--dry-run] [--owner ID] [--force] [--purge-unknown]`, `strata usage [--owner ID] [<sandbox-id>]`.
- **Events:** `gc.started`, `gc.completed` (freed bytes, deleted count, pending grace, `unknown_blobs`), `gc.aborted` (reason, sanity-brake flag).
