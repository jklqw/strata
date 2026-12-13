# ADR-0016: Checkpoint Clone via Manifest Re-Seal (Same-Owner Only)

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** Strata architecture (`S061`)
- **Related ADRs:** [ADR-0007](0007-per-owner-dedupe-and-key-isolation.md), [ADR-0013](0013-blob-format-v2-aad-hardening.md), [ADR-0014](0014-manifest-xattr-allowlist.md), [ADR-0015](0015-restore-staging-quota-and-atomic-swap.md)

## Context

Strata binds `sandbox_id` inside every checkpoint `manifest.Root` JSON header and enforces strict per-`(sandbox_id, kind)` monotonic rollback watermarks (`manifest_watermarks`). Naively pointing a cloned sandbox directly at the source sandbox's `checkpoints` row or `manifest_blob_id` fails `manifest.OpenRoot` validation (`sandbox_id` mismatch) and couples the clone's rollback watermark to the source sandbox.

## Decision

1. **Manifest Re-Seal (`same-owner only`):**
   - Cloning validates the source sandbox and completed source checkpoint(s) (`system` and/or `home`), streams entries from the verified source manifest via `manifest.ReadEntries`, and writes a **new manifest** for the clone sandbox with:
     - `sandbox_id = <clone_id>`
     - `seq = 1`
     - `parent_manifest_hash = ""` (fresh independent rollback watermark chain)
     - `kind` preserved (`system` / `home`)
     - `created_at = <clone time>`
     - `cloned_from = {source_sandbox_id, source_checkpoint_id, source_seq, source_manifest_sha256}` provenance recorded inside the authenticated `Root` record without changing `TreeSummaryHash`
   - **Data chunks are never copied or re-encrypted:** because same-owner sandboxes share `k_id` and `k_enc` (`ADR-0007`), every existing CDC data `chunk_id` is referenced directly in `chunk_refs` for the clone's new checkpoint. Only the compact manifest stream chunks and `Root` blob are re-sealed and uploaded.

2. **GC & Retention Safety:**
   - Cross-sandbox `checkpoint_references` are **not** required after the clone commits because the clone owns independent `checkpoints` and `chunk_refs` rows for every referenced data chunk and new manifest chunk.
   - **During re-sealing** (between source validation and atomic SQLite commit), clone acquires `gc.OwnerLocks.RLockOwner(owner_id)`, registers temporary `checkpoint_references (ref_kind = 'clone_job', ref_id = <job_id>)` rows so concurrent `DELETE`/retention cannot prune the source checkpoint, and inserts both reused data chunks and newly uploaded manifest chunks into `inflight_run_chunks`.
   - Once committed atomically in a single SQLite transaction (`sandboxes` + `checkpoints` + `chunk_refs` + `chunks` + `owner_gc_state` generation increment + clearing `inflight_run_chunks` and temp `checkpoint_references`), the clone is 100% independent: deleting the source checkpoint or source sandbox afterwards does not affect the clone or allow GC to reclaim chunks still referenced by the clone.

3. **Cold Start & Crash Recovery:**
   - Committed clones enter `state = cold` with newly allocated `userns` range, IPAM address, dual XFS `proj_id`, zero copied webhook URLs unless explicitly provided, and hydrate cleanly on first `Start`/`Hydrate` through the existing `restore` path (single-scope `--no-home` or `--no-system` clones hydrate the cloned scope cleanly and initialize the omitted directory empty).
   - Interrupted clones (`SIGKILL` before commit) leave zero committed sandbox rows; startup `CloneService.Reconcile` cleans `clone_runs`, `inflight_run_chunks`, temporary `checkpoint_references`, pre-allocated `userns`/`ipam`/`quota`, and any partial directories.

4. **Cross-Owner Clone:**
   - Explicitly refused in v0.1 (`ADR-0007`): chunk IDs and AEAD keys differ per owner, so zero-copy data-chunk reuse is impossible without full decrypt/re-encrypt across tenants.

## Consequences

- **Positive:** Fast O(manifest) cloning regardless of sandbox disk size; zero chunk duplication; strict tenant isolation; source deletion/GC independence; crash-safe atomic cutover.
- **Negative:** Manifest stream chunks are re-uploaded per clone (~KiB–MiB); cross-owner sharing remains out of scope for v0.1.
