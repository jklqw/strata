# ADR-0003: OverlayFS UID Mapping via Kernel Idmapped Mounts

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/host-probe.md`](../spike/host-probe.md), [`docs/spike/runtime-a.md`](../spike/runtime-a.md)

## Context

Under per-sandbox Linux user namespaces (`container UID 0..65535 -> host UID uid_base..uid_base+65535`), shared read-only lower layers (`layers/<sha256>/diff`) are owned by host `0:0`. For container `uid=0` and container users (e.g. `alice=10000`) to see correct ownership on base files without creating per-sandbox full copies on disk, four strategies were evaluated:
1. **Kernel idmapped bind mounts (`MS_IDMAP` / `X-mount.idmap=0:<uid_base>:65536`)** on each shared lower layer (kernel `>= 5.19` overlay support, verified on Ubuntu 24.04 `6.8.0-147`).
2. `chown`/copy upper only (breaks shared lower copy-up/permission semantics or duplicates base `153+ MiB` per sandbox).
3. `fuse-overlayfs` (extra FUSE daemon per sandbox, loses direct kernel page-cache `ovl_mmap` efficiency and hurts syscall latency).
4. `runsc` sentry-only mapping (leaves host `upper/` at `uid=0` and breaks `sudo`, see ADR-0001).

## Decision

Use **kernel idmapped mounts** on read-only lower layers (`mount --bind -o X-mount.idmap=0:<uid_base>:65536` / `mount_setattr`) before mounting OverlayFS, with `upper/` and `work/` pre-chowned to `uid_base:uid_base`. Minimum kernel remains `>= 6.1` (exceeding Linux `5.19` idmapped-lowerdir overlay support).

## Verified Quirks & Plan Amendments

1. **Whiteout host ownership (`S053`, `S054`, `S056`):** Kernel VFS creates `0/0` char whiteout nodes in host `upper/` owned by **`0:0`** even inside an idmapped overlay (`S007` measurement). All normal entries in `upper/` (`root=200000`, `_apt=200042`, `alice=210000`) carry `+uid_base`.
   - Checkpoint scanner (`S054`) MUST subtract `uid_base` for normal entries (asserting `0 <= unmapped < 65536`), while explicitly flagging `0/0` `S_IFCHR` as `KindWhiteout` with unmapped `0:0`.
   - Restore (`S056`) MUST apply `+target_uid_base` via `lchown` to normal entries and MUST skip `lchown` on `KindWhiteout` (`mknod S_IFCHR 0` as host root).
2. **`upper/` and `work/` pre-creation (`S029`):** Newly created `upper/` and `work/` directories MUST be `chown(uid_base, uid_base)` before mounting OverlayFS so container root can create top-level entries cleanly.
3. **Ubuntu 24.04 userns setup (`S031`):** `kernel.apparmor_restrict_unprivileged_userns=1` is enabled and `newuidmap` rejects `root` without `/etc/subuid` entries. `S031` writes `/proc/<pid>/{setgroups,uid_map,gid_map}` directly (or configures OCI `uidMappings`/`gidMappings` for `crun`).
