# ADR-0004: Disk Quota Enforcement via Dual XFS Project Quota IDs

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/quota.md`](../spike/quota.md), [`docs/spike/overlay.md`](../spike/overlay.md)

## Context

Each sandbox needs hard disk limits (`limits.disk_mb`) and accurate, separate per-sandbox storage usage reporting (`system_diff_bytes` vs `home_bytes`) without double-counting shared read-only lower layers (`du` on merged `rootfs/` overcounts `3.0 GiB` across 20 sandboxes in `S006`).

Candidates evaluated in `S009`: XFS `prjquota`, ext4 `prjquota`, btrfs `qgroups`, per-sandbox loopback images, and `soft-du` polling.

## Decision

1. **Production default (`xfs-prjquota`):** Require `STRATA_DATA_DIR` on XFS mounted with `prjquota`, using **two inheritable project IDs (`PROJINHERIT`) per sandbox**:
   - `proj_sys`: assigned identically to **`upper/` AND `work/`** (tracks & caps System Diff).
   - `proj_home`: assigned to **`home/`** (tracks & caps Home directory independently).
   - Shared `layers/` and `cache/` remain at `projid=0`.
2. **Secondary driver (`ext4-prjquota`):** Support ext4 with `-O project,quota` + `-o prjquota` via the same `quotactl`/project-ID driver where operators run Ubuntu ext4 hosts (`tune2fs 1.47.0` verified in VM).
3. **Dev fallback (`soft-du`):** Permitted only when configured for local unprivileged development; walks `upper/` + `home/` (never merged `rootfs/`), triggers a loud `strata doctor` warning, and is rejected unless explicitly enabled. `btrfs` qgroups and per-sandbox loop images are **rejected**.

## Measured Facts & Plan Amendments

- **Critical kernel rule (`S029` / `S042`):** Giving `upper/` and `work/` *different* project IDs causes OverlayFS copy-up and file creation to fail immediately with **`Read-only file system`** (`EXDEV` cross-project rename hazard, proven in `S009`). `upper/` and `work/` MUST share `proj_sys`.
- **`ENOSPC` semantics (`S042`):** Both XFS hard block limits and hard inode limits (`ihard`) fail writes with **`errno=28 (ENOSPC): No space left on device`** (not `EDQUOT`), and `df -h` inside the sandbox reflects each quota limit accurately.
- **O(1) Accounting (`S042` / `S069`):** `xfs_quota` / `quotactl` queries complete in O(1) (`9.38 ms` even via CLI wrapper vs `58.82 ms` for `du -sb` on just 2,000 files) with zero measurable steady-state write penalty.
- **`S042` & `S069` Scope Amendment:** Update quota allocation to reserve **two project IDs per sandbox** (`proj_sys` for `upper+work`, `proj_home` for `home`) and implement usage accounting directly via project-ID `quotactl` (`S042` -> `S069`).
