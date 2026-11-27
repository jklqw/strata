# ADR-0001: OCI Runtime and Isolation Driver (`crun` + `userns` Primary, `runsc` Optional Secondary)

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/host-probe.md`](../spike/host-probe.md), [`docs/spike/overlay.md`](../spike/overlay.md), [`docs/spike/runtime-a.md`](../spike/runtime-a.md), [`docs/spike/runtime-b.md`](../spike/runtime-b.md)

## Context

Strata runs multi-tenant Ubuntu 24.04 sandboxes where untrusted users hold root (`uid=0`) inside their container while sharing a single read-only base image (+ toolchains) on a single Linux host. The spike evaluated the primary candidates from §7:
- **Candidate A:** Native OCI runtime (`crun` / `runc`) + per-sandbox Linux `user` namespace (`65,536` host subids) + seccomp + capability bounding drop + cgroup v2 + host-isolated `netns`/`nftables` + idmapped OverlayFS.
- **Candidate B:** gVisor `runsc` (`systrap` platform) running over a host-mounted OverlayFS rootfs (`--overlay2=none`).
- **Candidates C / D:** Wrapper daemons (Podman/containerd) or microVMs (Kata/Firecracker, explicit non-goal for v0.1).

## Measured Comparison (`strata-dev` VM, Ubuntu 24.04.5, Kernel `6.8.0-147`)

| Criterion | `crun 1.14.1` + `userns` (`S006`/`S007`) | `runsc 20261123.1` `--overlay2=none` (`S008`) |
|---|---|---|
| Warm startup (`mount` -> ready, 20 runs) | **`21.7 ms` p50 / `23.2 ms` p95** | `54.1 ms` p50 / `58.9 ms` p95 |
| `apt-get`, `useradd`, HTTPS `curl`, overlayfs ops | **PASS (100% compat)** | **PASS** (slow `dpkg` `fsync` RPCs ~7.5m for 40 pkgs) |
| Non-root `su - alice -c 'sudo -n id'` (§9.3) | **PASS (`uid=0`)** | **FAIL (`effective uid is not 0`, exit `1`)** |
| Page-cache sharing (`N=1->10` host lower) | **PROVEN (`+2.2 MiB` `Cached`)** | **PROVEN (`+1.17 MiB` `Cached - Shmem`)** + `+6.6 MiB/sbx` `Shmem` |
| Idle memory overhead (`N=10` `free -m used` / `PSS`) | **`~16.2 MiB/sbx` / `11.0 MiB PSS`** | `19.6 MiB/sbx` / `14.5 MiB PSS` (`3` host procs) |
| `50,000 stat()` syscall cost | **`4.56 us/stat`** | `7.22 us/stat` (`14.22 us` w/ default `--overlay2`) |
| `sysbench cpu` throughput | `378.05 events/s` | `378.42 events/s` (`1.00x`) |
| Host UID isolation on `upper/` | **Per-sandbox `uid_base` (`200000+`)** | Unshifted (`0..10000`) without outer `userns` |

## Decision

1. Select **Candidate A (`crun` primary, `runc` OCI-compatible)** with per-sandbox Linux `userns`, idmapped OverlayFS lower layers, dropped privileged capabilities (`CAP_NET_RAW`, `CAP_MKNOD`, `CAP_SYS_ADMIN`, `CAP_SETFCAP`, etc.), hardened seccomp profile, cgroup v2 limits, and per-sandbox `netns`/`nftables` as Strata's **default runtime driver**.
2. Retain **Candidate B (`runsc`)** behind `internal/runtime`'s pluggable `Driver` interface (`S033`) for optional ultra-high-isolation tiers, provided the driver configures `--overlay2=none` (never default `--overlay2=root:self`), `--detach` (never `-d`), explicit `<runsc-root>/null-netns` unmount cleanup on delete, and surfaces its known `sudo`/file-capability compatibility caveat.

## Consequences & Plan Amendments

- **Plan scope amendments:**
  - **`S025` (`images`):** Strip file capabilities (`setcap -r /usr/bin/ping`) in the `ubuntu-24.04` base recipe so unprivileged `ping` executes without `CAP_NET_RAW` (`execve: EPERM` observed otherwise).
  - **`S032` (`oci`) / `S030` (`sandbox`):** Bind-mount generated `/etc/hosts` (`127.0.1.1 <hostname>`) so `sudo` resolves cleanly without stalling or warning.
  - **`S033` (`runtime`):** Implement `crun`/`runc` as primary driver; if `runsc` support is enabled, enforce `--overlay2=none`, `--detach`, and `null-netns` unmount cleanup.
  - **`S037` (`net`):** Configure `net.ipv4.ip_forward=1` on host and `net.ipv4.ping_group_range="0 2147483647"` in each sandbox `netns` from `init_user_ns` so ICMP works without `CAP_NET_RAW`.
