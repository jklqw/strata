# ADR-0009: Non-Apt Composable Toolchain Layers and Base Layer Tuning

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/overlay.md`](../spike/overlay.md), [`docs/spike/runtime-a.md`](../spike/runtime-a.md), [`docs/spike/runtime-b.md`](../spike/runtime-b.md)

## Context

Sandboxes specify an immutable base image (`ubuntu-24.04@1.0.0`) plus an arbitrary subset of optional toolchain layers (`toolchains: ["node-lts", "python-3.12", ...]`). In OverlayFS, stacking multiple lower layers created via `apt`/`dpkg` collides on shared `/var/lib/dpkg/status` and `/var/lib/apt/*` files (highest layer masks lower package databases).

Meanwhile, Phase S0 measurements surfaced two concrete build-time requirements for the Ubuntu 24.04 base layer (`S023` & `S025`):
1. `mmdebstrap` building an `ubuntu-24.04` `minbase` (`153 MiB`, `8,328` entries) on loopback XFS took **`1,064.7 s` (`17m46s`)** because `dpkg` calls `fsync()` per unpacked file/info database entry.
2. `/usr/bin/ping` in Ubuntu 24.04 ships with `security.capability = cap_net_raw=ep`, causing **`execve` `EPERM`** under both `crun` (`S007`) and `runsc` (`S008`) when `CAP_NET_RAW` is dropped from the sandbox bounding set.

## Decision

1. **Non-apt composable toolchains (`S026`):** Install every toolchain layer self-contained under `/opt/strata/toolchains/<name>/` and activate it via `/etc/profile.d/strata-<name>.sh` (+ `/etc/environment` snippets where non-login shells need `PATH`), touching zero `dpkg`/`apt` state. Any subset of `<= 9` toolchains composes cleanly over the base layer in OverlayFS `lowerdir`.
2. **Base builder optimization (`S023` amended):** Pass `--dpkgopt='force-unsafe-io'` to `mmdebstrap` while assembling scratch layers, followed by an explicit host `sync` before sealing immutable layer SHA-256 digests (`0555`).
3. **Capability stripping in base recipe (`S025` amended):** Run `setcap -r /usr/bin/ping` (and audit/strip any unnecessary file capabilities) inside `ubuntu-24.04` base build so `ping` operates via unprivileged ICMP `SOCK_DGRAM` (`ping_group_range`, configured by `S037`).

## Consequences

- Toolchain layers compose cleanly in any order/subset (`S026`), share host page cache just like the base layer (`S006`), and build orders of magnitude faster (`S023`).
- In-sandbox `apt install` continues to work cleanly into per-sandbox `upper/` (`S007`/`S008`) because lower toolchain layers never shadow `/var/lib/dpkg/status`.
