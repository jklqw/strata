# ADR-0008: Separate Home Directory Lifecycle, Dual Quota, and Daemon-Mediated Home API

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/quota.md`](../spike/quota.md), [`docs/spike/runtime-a.md`](../spike/runtime-a.md)

## Context

Hearth (and Drive sync workers) must inspect, hydrate, flush, and synchronize each user's `/home/<username>` independently of OS package changes in `/` (`upper/`), without direct host-filesystem root access to `STRATA_DATA_DIR` (`0700 root`). Furthermore, filling `/var/tmp` or installing apt packages must not arbitrarily corrupt/block user home writes (or prevent measuring `home` separately from `system_diff`).

## Decision

1. Keep `sandboxes/<id>/home/` **outside** OverlayFS `upper/` and bind-mount it at `/home/<username>` inside the container (`lower` has an empty `/home`).
2. Assign `home/` its own XFS project quota ID (`proj_home`) separate from `upper+work` (`proj_sys`) per **ADR-0004** (proven in `S009`).
3. Expose file tree/read/write/delete/move/SSE change events strictly through `stratad`'s **Home API** (`S041`), jailed via Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` to prevent symlink escapes or TOCTOU traversal, paired with HMAC-signed `pre_start` / `post_stop` hooks (`S060`, Appendix A.3).
4. Checkpoint jobs (`S055`) capture `system_diff` and `home` separately so callers can back up, restore, or evict independently.

## Measured Evidence & Plan Impact

- `S009` proved dual project IDs isolate `ENOSPC` (`home` wrote `8.0 MiB` cleanly while `upper` was 100% full at `32 MiB`) and report separate `df -h` and O(1) `xfs_quota` usage counters (`9.38 ms` vs `58.82 ms` `du`).
- `S041` (`home`) and `S042` (`disk`) must ensure `home/` is `chown`'d to `(uid_base + uid, uid_base + uid)` cleanly under `userns` and guarded against symlink/hardlink escapes outside `home/`.
