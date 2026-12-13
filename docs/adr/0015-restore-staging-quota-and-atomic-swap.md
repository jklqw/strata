# ADR-0015: Same-Filesystem Restore Staging, XFS Project Quota Avoidance, and Atomic Swap

- **Status:** Accepted
- **Date:** 2026-12-13
- **Related:** ADR-0004 (dual XFS `prjquota`), ADR-0012 (combined disk quota rebalancing), ADR-0014 (xattr & POSIX mode preservation), S056 (`internal/restore`)

## Context

Restoring a sandbox's System Diff (`upper/`) or Home (`home/`) directory requires:
1. Never modifying or exposing the existing live tree if decryption, integrity verification, quota, or I/O fails mid-restore.
2. Performing the final swap without any window where `upper/` or `home/` is missing, and without `EXDEV` cross-device failures.
3. Succeeding when an active sandbox is already using >50% (e.g., 60%) of its `limits.disk_mb` XFS project quota budget (temporarily holding both old and staged trees totaling 120% on the host XFS volume before cleanup).
4. Enforcing clean mount/FD consistency and user-namespace UID/POSIX mode safety against hostile manifests.

## Decision

1. **Same-FS Staging with Uncharged Project ID (`projid = 0`):**
   - Stage into `<STRATA_DATA_DIR>/sandboxes/<id>/.restore-stage-<scope>-<run_id>` (mode `0o700`), on the exact same filesystem as `upper/` and `home/`.
   - Because `sandboxes/<id>` carries `projid = 0` without `FS_XFLAG_PROJINHERIT`, and staging explicitly resets `fsx_projid = 0` (clearing `FS_XFLAG_PROJINHERIT`), materializing a 60%+ checkpoint into staging is never double-charged to `proj_id_sys` or `proj_id_home` and cannot fail with transient `EDQUOT` against the sandbox's quota.
   - Pre-swap, `restore` validates that the checkpoint's allocated physical extent bytes (ignoring sparse `ExtentHole` gaps, matching XFS block accounting) do not exceed `limits.disk_mb`, failing safely before any mutation if quota was shrunk below the checkpoint's size.

2. **Atomic Swap + Pre-Label Old-Tree Removal + Elastic Rebalance:**
   - Once `manifest.ReadEntries` and staging `TreeSummaryHash` verification pass, call `unix.Syncfs` on staging, then atomically swap `<stage>` and `<target>` (`upper` or `home`) via `unix.Renameat2(..., RENAME_EXCHANGE)` (or `RENAME_NOREPLACE` during cold hydrate when `<target>` does not exist).
   - **Order matters:** immediately remove the swapped-out old tree (`os.RemoveAll`) *first* (freeing 100% of old `proj_id_sys` / `proj_id_home` blocks), recreate/clean `work/` for `system` scope, clear `snapshot_file_index` for `(sandbox_id, scope)`, and **only then** invoke `quota.Manager.EnsureSandbox` (`SetProjectIDRecursive` + elastic rebalance). This ensures the project quota transitions cleanly (`60% -> 0% -> 60%`) rather than peaking at `120%`.

3. **Crash Recovery (`restore_runs`):**
   - Persist `restore_runs` phases (`prepare`, `verify`, `materialize`, `swap`, `cleanup`, `completed`, `failed`) in SQLite (`0012_restore_jobs.sql`).
   - On daemon startup (`restore.Service.Reconcile`), any leftover pre-swap `.restore-stage-*` directory is removed leaving the previous `upper/`/`home/` untouched; any run interrupted in `swap` or `cleanup` completes old-tree removal and runs `quota.Manager.EnsureSandbox`.

4. **Sandbox Lifecycle Precondition (System & Home):**
   - Both `system` and `home` restores require sandbox state `stopped` (or `cold`). While `RENAME_EXCHANGE` on `home/` while running is tempting, an active container holds an open bind mount on `<sbDir>/home` in its mount namespace; swapping the host directory underneath an active bind mount leaves the running container bound to the unlinked old directory inode (split-brain). Stopping the container first ensures clean mount/FD consistency.

5. **Setuid/Setgid & Ownership Policy:**
   - Per ADR-0014, normal entries (`dir`, `file`, `hardlink`) preserve `0o7777` POSIX mode bits (`setuid`/`setgid`/`sticky` needed by Ubuntu `sudo` and `dpkg --verify`) while strictly bounding unmapped IDs (`0 <= uid,gid <= 65535`) and shifting them by `userns_uid_base` so no container file ever resolves to host `0:0` when userns is enabled.
   - OverlayFS whiteouts (`0/0` char devices, permitted only in `system` scope) are forced to host `0:0` ownership (per `AGENTS.md` §9.2 / ADR-0003) and fixed non-executable mode `0o644` (never setuid/setgid).

## Consequences

- Restores of sandboxes using >50% of `limits.disk_mb` succeed reliably without `EDQUOT`, provided host volume free space holds temporary double usage during staging (checked by admission control / host free space).
- Every `RENAME_EXCHANGE` leaves zero window with a missing `upper/` or `home/`, and a single startup `Reconcile` prevents leaked staging directories or unlabeled project IDs after `SIGKILL`.
