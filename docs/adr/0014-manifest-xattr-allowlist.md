# ADR-0014: Checkpoint Manifest Extended Attribute Allow-List and Mode Policy

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** Strata Phase S4 (`S053`)
- **Depends On:** [ADR-0003](0003-overlayfs-uid-mapping-via-idmapped-mounts.md), [ADR-0005](0005-checkpoint-per-file-manifest-cdc.md)

## Context

Checkpoint scanning (`S054`) and restoration (`S056`) traverse untrusted per-sandbox `upper/` and `home/` directories where container `root` or unprivileged users can attach arbitrary extended attributes (`xattr`s) and mode bits. Restoring host-interpreted attributes (`security.*`, `system.*`, arbitrary `trusted.*`) risks privilege escalation, cross-namespace capability leakage, or OverlayFS corruption.

## Decision

Enforce a strict, explicit allow-list in `internal/manifest`, `internal/snapshot`, and `internal/restore`:

1. **`user.*`:** **Preserve** (up to 64 attributes per entry, 255-byte name, 64 KiB value). These are unprivileged user metadata namespaces required by guest tools.
2. **`trusted.overlay.opaque`:** **Preserve explicitly on directories only** when equal to `"y"`, normalized into `Entry.Opaque = true` in the manifest and restored via `lsetxattr("trusted.overlay.opaque", "y")` on directories. Because Strata mounts OverlayFS with `redirect_dir=off,metacopy=off,index=off,xino=off` (`S007`/`S029`), no other `trusted.overlay.*` attributes are required; any other `trusted.overlay.*` (such as `impure`/`origin`) or non-`"y"` values are **dropped** during scan and **rejected** on manifest decode.
3. **`security.capability`:** **Drop and log** during scan, and **reject** in decoded manifests. Inside a user namespace, Linux stores namespaced VFS revision-3 file capabilities referencing the sandbox's `uid_base`. Retaining them across restores risks breaking base image capability hardening (`setcap -r /usr/bin/ping`, `ADR-0009`) or rebinding capabilities if `uid_base` changes on clone/restore.
4. **All other xattrs (`security.selinux`, `security.ima`, `system.posix_acl_*`, remaining `trusted.*`):** **Drop** on scan and **reject** as invalid manifest entries on decode.
5. **Mode bits (`setuid`/`setgid`/`sticky`):** **Preserve** `0o7777` mode bits on regular files/dirs inside the container UID namespace (`0..65535`). Because all sandbox processes execute inside an unprivileged user namespace (`uid_base >= 200000`) with `NoNewPrivileges = false` and `CapBnd = 0x000405fb` (`docs/security.md`), guest `setuid` binaries (e.g., `/usr/bin/sudo`) never grant host privileges while remaining functional after restore.

## Consequences

- Manifest decoding fails hard if any entry carries a non-allow-listed xattr or invalid `Opaque` flag.
- Scanner logs a structured warning/audit note whenever `security.capability` is encountered and stripped.
