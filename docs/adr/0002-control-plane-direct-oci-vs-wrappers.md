# ADR-0002: Direct OCI Bundle + Runtime CLI vs Containerd / Podman Wrappers

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/overlay.md`](../spike/overlay.md), [`docs/spike/runtime-a.md`](../spike/runtime-a.md), [`docs/spike/quota.md`](../spike/quota.md)

## Context

Strata requires direct, lifecycle-independent control over:
1. Per-sandbox `upper/` and `work/` directories on an XFS `prjquota`-managed filesystem so system diffs can be frozen, scanned for CDC checkpoints, restored atomically, evicted cold, hydrated warm, and diffed offline while stopped.
2. Separate bind-mounted `home/` directory with its own XFS project ID (`proj_home`) outside OverlayFS `upper/`.
3. Per-sandbox `lowerdir` composition of idmapped read-only base + selected toolchain layers (`redirect_dir=off,metacopy=off,index=off,xino=off`).

High-level engines (Docker, Podman `--rootfs :O`, containerd snapshotters) hide or own their overlay graph drivers, inject daemon-specific metadata/xattrs, or prevent clean unprivileged host UID/GID offsets mixed with XFS dual project quotas and explicit crash reconciliation.

## Decision

`stratad` generates a standard OCI `config.json` bundle directly (`internal/oci`) and drives `crun` / `runc` (or optionally `runsc`) directly via `internal/runtime`, managing OverlayFS mounts (`internal/overlay`), idmapped lower mounts (`internal/userns`), cgroups (`internal/cgroup`), network namespaces (`internal/net`), and XFS quotas (`internal/quota`) itself.

## Consequences

- **Positive:**
  - Zero daemon-in-daemon dependency; `stratad` is a single self-contained root daemon with full crash reconciliation (`S036`).
  - Proven `21.7 ms` p50 warm start latency (`S007`), `O(1)` dual-projid disk quota isolation (`S009`), and direct access to clean `upper/` trees for `S054`/`S055` checkpointing.
- **Negative / Obligations:**
  - `stratad` owns mount/netns/cgroup teardown and leak detection (`S020`, `S036`), seccomp profile maintenance (`S032`), and `/proc/<pid>` namespace setup rather than delegating them to containerd/Podman.
