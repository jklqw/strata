# ADR-0012: Combined Disk Budget Enforcement Across Dual XFS Project IDs

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Strata Phase S3 (`S042`)
- **Depends On:** [ADR-0004](0004-disk-quota-xfs-prjquota-dual-ids.md), [ADR-0008](0008-home-directory-lifecycle-and-api.md)

## Context

Each sandbox declares a single combined disk limit `limits.disk_mb` (budget $B$ bytes) covering **both** the System Diff (`upper/` + `work/`) and the user's `home/` directory, while reporting `system_diff_bytes` and `home_bytes` separately (`S042` / `S069`).

Per ADR-0004, `upper/`+`work/` MUST use project ID `proj_id_sys` and `home/` MUST use a distinct project ID `proj_id_home` so that:
1. OverlayFS copy-up (`work/` → `upper/`) shares the same project ID and never fails with `EXDEV`.
2. Both trees get $O(1)$ kernel-maintained byte and inode accounting (`Q_XGETQUOTA`).

However, XFS `prjquota` enforces hard block limits (`d_blk_hardlimit`) and hard inode limits (`d_ino_hardlimit`) **per project ID**, not across a group of project IDs:
- Setting both projects to $B$ allows up to $2B$ worst-case storage.
- Splitting statically ($B/2$ each) falsely blocks legitimate workloads (e.g., `apt install` consuming 85% of $B$ in `upper/` while `home/` is nearly empty, or uploading a dataset filling 85% of $B$ in `home/`).

## Options Considered

1. **Static split (e.g., 50/50 or user-configured weights):** Simple, zero coordination, but breaks single-tree utilization of `limits.disk_mb` and requires API schema changes not present in `§9.1`.
2. **Single project ID across `upper+work+home`:** Enforces exact sum $B$ directly in XFS, but loses $O(1)$ kernel separation of `system_diff_bytes` vs `home_bytes` (forcing $O(N)$ `du` walks for stats and threshold breakdown) and prevents independent home lifecycle/rebind optimizations.
3. **Dynamic Elastic Rebalancing Controller over dual project IDs (Chosen):** Maintain `proj_id_sys` (`upper+work`) and `proj_id_home` (`home`) via `quotactl` (`SYS_QUOTACTL_FD` / `SYS_QUOTACTL` + `FS_IOC_FSSETXATTR`) and continuously rebalance each project's hard block and inode limits to the remaining budget after subtracting the sibling project's usage.

## Decision

Adopt **Option 3 (Dynamic Elastic Rebalancing Controller)** for `xfs-prjquota` (and `ext4-prjquota`):

1. **Per-sandbox persistent project IDs:** Store `(proj_id_sys, proj_id_home)` in SQLite (`quota_allocations` table, unique `proj_id` constraint), inherited recursively (`FS_XFLAG_PROJINHERIT`) on `upper/+work/` and `home/` via `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`. Project IDs are released **only on purge** (`DELETE ...?purge=true`).
2. **Combined byte & inode budgets:**
   - Byte budget $B = \text{limits.disk\_mb} \times 1024^2$.
   - Inode budget $I = \max(8192,\; \text{limits.disk\_mb} \times 256)$.
3. **Rebalance rule:** Given measured kernel usage $(u_{\text{sys}}, n_{\text{sys}})$ and $(u_{\text{home}}, n_{\text{home}})$ (blocks in 512 B units `d_bcount * 512`, inodes `d_icount`):
   - If $u_{\text{sys}} + u_{\text{home}} < B$:
     - $h_{\text{sys}} = \max(u_{\text{sys}},\; B - u_{\text{home}})$
     - $h_{\text{home}} = \max(u_{\text{home}},\; B - u_{\text{sys}})$
   - If $u_{\text{sys}} + u_{\text{home}} \ge B$:
     - Clamp both immediately to current usage ($h_{\text{sys}} = u_{\text{sys}}$, $h_{\text{home}} = u_{\text{home}}$) so neither `upper/` nor `home/` can allocate any additional blocks until files are removed or `limits.disk_mb` is raised.
   - Apply the symmetric formula to inode hard limits $i_{\text{sys}}, i_{\text{home}}$ against $I$.
4. **Rebalance triggers & worst-case overshoot window:**
   - **Synchronous triggers:** sandbox creation, runtime `Start`, `PATCH /limits`, `Home API` uploads (`PUT`), and explicit stats/quota queries.
   - **Periodic background ticker:** runs every $\Delta t = 1\text{ s}$ for active (`running`/`paused`) sandboxes (plus dirty tracking).
   - **Guaranteed bounds:**
     - **Single-tree or sequential writes:** **0 B overshoot** above $B$ (and 100% of $B$ usable by either tree).
     - **Concurrent dual-writer worst case (`upper/` + `home/` saturated simultaneously):** at most $\min(B,\; \Delta t \cdot (R_{\text{sys}} + R_{\text{home}}))$ transient overshoot during one `1s` rebalance window before both limits clamp to current usage and the kernel rejects all subsequent allocations with `ENOSPC`.
     - Existing files are **never truncated or deleted** (R11) when a `PATCH` shrinks `limits.disk_mb` below current usage or during a dual-writer clamp; writes remain blocked with `ENOSPC` until usage drops below $B$.
5. **Quota error & event semantics:**
   - Threshold events (`quota.disk_threshold`) are emitted deduplicated at `80%`, `95%`, and `100%` of $B$ (reset when usage ratio drops below threshold).
   - XFS enforces hard block & inode limits with `ENOSPC` (Home API maps `ENOSPC`/`EDQUOT` to `HTTP 507 disk_quota_exceeded`; in-sandbox tools like `apt` observe standard `No space left on device` cleanly).
   - `soft-du` dev-only mode logs a loud warning at startup/apply and performs safe descriptor walks (`upper/` + `home/`, excluding merged `rootfs/`) to emit thresholds and block Home API writes when over budget.
