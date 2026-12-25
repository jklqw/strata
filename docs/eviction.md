# Strata Warm ↔ Cold Eviction & Hydration (`internal/runtime/evict.go`)

Eviction reclaims local host disk (`upper/`, `work/`, `home/`) from stopped warm sandboxes after proving their state is durably preserved in encrypted `BlobStore` checkpoints (`S059`), while preserving identity, networking, and quota reservations for instant or transparent cold-to-warm hydration on `:start`.

---

## 1. Eviction Preconditions (All Verified Immediately Before Deletion)

`Controller.Evict(ctx, sandboxID, opts)` (and `POST /v1/sandboxes/{id}:evict` / `strata evict`) refuses with `409 Conflict` unless every precondition holds:

1. **Lifecycle state:** Sandbox is `stopped` (warm) and not currently mid-network-operation (`setNetOpActive`).
2. **No active lifecycle/checkpoint jobs:** Zero `queued`/`running` jobs (`checkpoint.create`, `checkpoint.restore`, `sandbox.evict`, `sandbox.hydrate`, `sandbox.clone`) and zero in-flight `checkpoint_runs` or `restore_runs` on `sandbox_id`.
3. **Host `post_stop` hook succeeded:** If `sandbox.hooks.post_stop` is configured, `hooks.EnsurePostStopReadyForEvict` verifies via SQLite (`hook_deliveries`) that the latest `post_stop` delivery succeeded (`2xx`). Eviction performs **no network hook I/O** directly.
4. **Fresh consistent checkpoints exist for BOTH `system` and `home`:**
   - Checks `resolveCurrentEvictCheckpoints`: loads latest `completed` system & home checkpoints, loads `snapshot_file_index`, and runs a rooted traversal (`isScopeTreeCurrentRooted`) validating `(dev, ino, size, mtime_ns, ctime_ns)` anchors + absence of any unindexed regular files/dirs.
   - If stale or missing and `take_checkpoint != false`, runs a synchronous `ModeConsistent` `ScopeBoth` checkpoint cleanly outside `lockSandbox` (`--no-checkpoint` fails immediately instead).
5. **Immediate store durability re-verification (`verifyRestorable`):** Runs `checkpoint.VerifyRestorable` (full `OpenRoot` manifest root signature/HMAC authentication + `BlobStore.Check` confirming every manifest and data chunk exists in `BlobStore`) **without holding `Controller` locks** immediately before local transition.

---

## 2. Crash-Safe Two-Phase Trash & F1 Lost-Write Prevention

Between freshness verification and local directory removal, daemon-mediated Home API endpoints (`PUT`, `DELETE`, `move`) could concurrently write to `home/`. Strata prevents silent write loss with **two independent defenses**:

1. **Filesystem Writer Lock Domain (`sandbox.FSWriterLocks`):**
   - Home API writers take `RLockFSWriter(sb.ID)` and re-check `sb.State` inside the critical section, failing with `409 Conflict` if `evicting`, `cold`, `hydrating`, or `restoring` (active restore run).
   - `evictFinishLocked`, `restore`, `hydrate`, and `purge` acquire exclusive `LockFSWriter(sb.ID)`.
2. **Same-Filesystem Atomic Trash + Post-Trash Anchor Verification:**
   - Re-verifies `state == stopped`, active jobs, `post_stop`, and `resolveCurrentEvictCheckpoints` under `LockFSWriter`.
   - CAS transitions `stopped -> evicting` and inserts an `eviction_runs` intent record (`phase = 'prepare'`).
   - Atomically renames `upper`, `work`, `home` via `renameat2` into a hidden same-filesystem directory `.evict-trash-<runID>` (preserving XFS instant metadata move with zero cross-FS copy).
   - **Post-trash verification pass (`verifyTrashedTreesAgainstCheckpoint`):** Walks the trashed `upper` & `home` directories against `snapshot_file_index` anchors (size, `ctime`, `inode`) and verifies extent digests where any anchor differs. If **anything** diverged, Strata renames `upper`/`work`/`home` back from trash, aborts eviction (`evictPhaseRolledBack`), emits `sandbox.eviction_aborted`, CAS resets `evicting -> stopped`, and returns `409 Conflict`.
   - Stamps `evictPhaseTrashed` with `trash_expires_at = now + checkpoint.evict_trash_minutes` (default `10m`) and CAS transitions `evicting -> cold` (`sandbox.evicted` event).
   - Expired `.evict-trash-*` trees are purged asynchronously/periodically with `openat2`-rooted removals **only after `trash_expires_at` elapses** (or via explicit purge), enabling instant pre-expiry rollback (`RollbackEviction`) if needed.

---

## 3. Preserved Resources Across Cold Cycles (`ADR-0011`, `ADR-0012`)

Eviction reclaims **only** ephemeral `upper/`, `work/`, and `home/` content. Until `DELETE /v1/sandboxes/{id}?purge=true`, Strata retains:
- Sandbox SQLite row (`spec.json`, `image`, `toolchains`, `limits`, `hooks`, `env`, `checkpoint_policy`);
- Subordinate UID/GID slice (`subid_allocations`: `userns_uid_base`, `userns_gid_base`);
- XFS project quota IDs (`proj_id_sys`, `proj_id_home`) and IPAM `/32` reservation (`ipam`); and
- All committed checkpoint rows and `manifest_watermarks`.

This guarantees sandbox restarts never re-chown or drift UIDs, never collide on IPs, and immediately restore dual XFS quotas on hydration.

---

## 4. Cold-to-Warm Hydration (`Controller.Hydrate` & Auto-Hydrate on `Start`)

- **Trigger:** `POST /v1/sandboxes/{id}:hydrate` (`strata hydrate`), or transparently inside `Controller.Start` when `state == cold` (after `pre_start` webhook succeeds).
- **Flow:**
  1. CAS transitions `cold -> hydrating` (note on `Controller.Start`: `cold -> starting` runs `pre_start` first, returns to `cold` if `pre_start` fails, or transitions to `hydrating` cleanly), emits `hydrate.progress` events.
  2. Finds latest completed `system` and/or `home` checkpoints (`clone --no-home` / `--no-system` cold sandboxes may have only one scope; the omitted scope initializes cleanly empty with proper ownership and `proj_id`).
  3. Invokes `restore.Service` (verification, decryption, chunk decompression, HMAC verification, rooted materialization, XFS `proj_id` labeling, atomic swap, watermark checks) cleanly outside `Controller.lockSandbox`.
  4. On any failure (tampered chunk, missing blob, rollback/fork mismatch), deletes partial `upper`/`work`/`home`, resets `hydrating -> cold`, and returns an error (`ErrCorrupt` etc.) — never starting a half-hydrated sandbox.
  5. On success, transitions `hydrating -> stopped` (if explicit `:hydrate`) or proceeds directly into overlay/cgroup/net/runtime launch (if `:start`), emitting `sandbox.hydrated`.

---

## 5. Lock Order & Crash Recovery (`Reconcile`)

Global `Controller.opMu` was removed in `F2` to prevent head-of-line blocking across sandboxes. `Controller.Reconcile` iterates sandboxes non-blockingly using `tryLockSandbox`:

```
  1. Controller.lockSandbox(sandboxID)      [local container/overlay/net/cgroup ops]
  2. gc.OwnerLocks                          [RLockOwner: checkpoint/restore/clone/diff; LockOwner: GC]
  3. checkpoint/restore.Service.lockSandbox [per-sandbox job & DB coordination]
  4. sandbox.FSWriterLocks                  [RLockFSWriter: Home writers; LockFSWriter: evict/restore/hydrate/purge]
  5. store.Store SQLite Tx                  [short metadata transactions only]
```

No lock (including `lockSandbox`, `OwnerLocks`, `FSWriterLocks`, or SQLite transactions) is held across `BlobStore` transfers or `hooks` network I/O. If `stratad` receives `kill -9` during `evicting`, `Reconcile` either finishes `evicting -> cold` if `evictPhaseTrashed` and both checkpoints are committed, or atomically rolls back from trash to `stopped(warm)`; if killed during `hydrating`, `Reconcile` removes any partial staging/`upper`/`work`/`home` and resets cleanly to `cold`.
