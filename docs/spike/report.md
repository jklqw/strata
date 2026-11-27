# Strata Phase S0 Spike Report & Architectural Decision Synthesis (`S011`)

> **Date:** 2026-11-27
> **Environment:** `strata-dev` VM (Ubuntu 24.04.5 LTS, kernel `6.8.0-147-generic`, 4 vCPU, 7,936 MiB RAM, 20 GiB loopback XFS with `prjquota`) & Fedora 43 workstation (`7.2.11`)
> **Individual Spike Reports:** [`host-probe.md`](host-probe.md) (`S005`) · [`overlay.md`](overlay.md) (`S006`) · [`runtime-a.md`](runtime-a.md) (`S007`) · [`runtime-b.md`](runtime-b.md) (`S008`) · [`quota.md`](quota.md) (`S009`) · [`checkpoint.md`](checkpoint.md) (`S010`)
> **Raw Transcripts:** [`raw/s006-overlay.txt`](raw/s006-overlay.txt) · [`raw/s007-runtime-a.txt`](raw/s007-runtime-a.txt) · [`raw/s008-runtime-b.txt`](raw/s008-runtime-b.txt) · [`raw/s009-quota.txt`](raw/s009-quota.txt) · [`raw/s010-checkpoint.txt`](raw/s010-checkpoint.txt)
> **Architecture Decision Records:** [`docs/adr/README.md`](../adr/README.md) (`ADR-0001`..`ADR-0010`)

## 1. Executive Summary & Hypothesis Verdict

All core Phase S0 hypotheses in `AGENTS.md` §7 are **EMPIRICALLY CONFIRMED**, with several critical kernel-level constraints uncovered and folded into implementation amendments before Phase S1 begins:

1. **Shared read-only OverlayFS lower works at O(1) disk and page-cache cost (`S006`):** Across `N = 1 -> 20` active sandboxes sharing a real `153 MiB` (`8,328`-entry) `mmdebstrap` Ubuntu 24.04 base, kernel `Cached` rose only **`+2.4 MiB`** total (`187,760 -> 190,220 kB`) and XFS disk usage stayed **`+0 MiB`** (`582 MiB` flat), versus **`6,809,420 kB` (`6.49 GiB`)** `Cached` and **`+3,130 MiB`** disk under full copies. Average `PSS` fell to **`10.2 MiB` per sandbox** (`11,090 kB Shared_Clean`).
2. **`crun` + per-sandbox `userns` + kernel idmapped lowerdir is the clear default runtime (`ADR-0001`..`0003`, `S007`):** Achieves **`21.7 ms` p50 / `23.2 ms` p95** warm startup (129x headroom under the `<= 3,000 ms` NFR), full guest compatibility (`apt-get`, `useradd`, `sudo`, `curl`, copy-up, hardlinks, whiteouts, opaque dirs), and clean host UID isolation (`uid_base=200000..265535`). **`runsc` (`S008`)** works as a secondary driver only when invoked with `--overlay2=none --detach` (otherwise writes vanish into Sentry's internal filestore and `upper/` stays empty), adds higher memory (`19.6 MiB/sbx` + `54.1 ms` p50), and breaks non-root `sudo` (`effective uid is not 0`).
3. **Dual XFS Project Quota IDs enforce isolation and O(1) home/system accounting (`ADR-0004`, `S009`):** Assigning separate `PROJINHERIT` IDs to `upper+work` (`proj_sys`) and `home` (`proj_home`) isolates `ENOSPC` across `/` and `/home/<username>`, reflects both limits inside `df -h`, and cuts quota/usage queries to **`9.38 ms` O(1)** (vs `58.82 ms` `du -sb` on 2,000 files). However, **`upper/` and `work/` MUST share one project ID** or OverlayFS copy-up immediately fails with `Read-only file system` (`EXDEV`).
4. **Encrypted CDC Checkpoints preserve every Linux/OverlayFS edge case with 0.10% incremental deltas (`ADR-0005`..`0007`, `S010`):** Per-file manifests + FastCDC + `zstd` + `XChaCha20-Poly1305` (with per-owner HKDF keys + canonical AAD) achieved 100% round-trip equality across `0/0` whiteouts, `trusted.overlay.opaque="y"`, UTF-8 xattrs, hardlinks, symlinks, and sparse `64 MiB` holes (`8,192 B` allocated). On a `1 GiB` tree, a `4 KiB` mutation + new file took **`78 ms` and uploaded `1,078,628 B` (`0.10%`)**, down from `21.209 s` / `872.5 MiB` (`48.3 MiB/s`) for the full baseline.

---

## 2. Empirical Decision Matrix

### 2.1 Runtime & Isolation Architecture (`ADR-0001`, `ADR-0002`, `ADR-0003`)

| Dimension | Candidate A *(Chosen Primary)*: `crun` + `userns` + idmapped overlay | Candidate B *(Secondary Driver)*: `runsc` (`systrap`) `--overlay2=none` | Full-Copy / Wrapper Baseline |
|---|---|---|---|
| **Security & Isolation Boundary** | Linux `userns` (unprivileged on host `uid=200000+`), seccomp, dropped caps (`CAP_NET_RAW/MKNOD/SETFCAP` gone), cgroup v2, host `netns`+`nft` | User-space gVisor Sentry kernel (`systrap` syscall interception); unshifted `0..10000` in `upper/` unless outer `userns` wrapped | Depends on engine; unshared base or Docker socket assumptions |
| **Lower Page-Cache Sharing** | **Proven O(1):** `+2.4 MiB` `Cached` (`N=1->20`), `11.09 MiB` `Shared_Clean`, `+0 MiB` XFS disk | **Proven on host:** `+1.17 MiB` (`Cached - Shmem`, `N=1->10`) + `+6.6 MiB/sbx` guest `Shmem` | **O(N) blowup:** `6.49 GiB` `Cached`, `+3.06 GiB` disk (`N=20`) |
| **Idle RAM Density (`free -m used` / `PSS`)** | **`~15.1–16.2 MiB/sbx` used / `10.2–11.0 MiB PSS`** | `19.6 MiB/sbx` used / `14.5 MiB PSS` (`3` host procs/sbx) | `~33.1 MiB/sbx` used / `21.2 MiB PSS` |
| **Warm Startup (`p50` / `p95`, `N=20`)** | **`21.7 ms` / `23.2 ms`** (`min 19.7`, `max 23.9`) | `54.1 ms` / `58.9 ms` (`min 48.1`, `max 229.1`) | Exceeds bare overlay (`N/A`) |
| **Compute & Syscall Perf (`S008`)** | `sysbench`: `378.05/s` · `50k stat`: **`4.56 us`** · `4K seqW+fsync`: `26.2 MiB/s` · `4K randR`: `144 MiB/s` | `sysbench`: `378.42/s` (`1.00x`) · `50k stat`: `7.22 us` · `4K seqW`: `37.4 MiB/s` · `4K randR`: `525 MiB/s` | N/A |
| **Ubuntu 24.04 Guest Compatibility** | **100% (`apt`, `useradd`, `sudo`, `curl`, hardlink, whiteout, `opaque`, `ping` w/ `S025`+`S037`)** | **Gaps:** `sudo` fails (`effective uid is not 0`), `dpkg` ~7.5m on loopback XFS, `ping` fails fcaps, `null-netns` mount leak | Varies; containerd/Podman hide custom `upper/` lifecycle |
| **Minimum Kernel Requirement** | **Linux `>= 5.19` (target `>= 6.1`)** + `overlay` idmap + `cgroup2` | Linux `>= 6.1` (`systrap`), optional external binary | >= 5.15 |
| **Control-Plane Complexity** | Low/Medium: single direct OCI `config.json` builder (`stratad`), exact lifecycle/crash reconcile | Medium: requires `--overlay2=none`, `--detach`, and explicit `null-netns` unmount handling | High: fights containerd/Podman internal snapshotters |

### 2.2 Storage, Quota & Checkpoint Architecture (`ADR-0004`..`ADR-0009`)

| Decision Area | Chosen Option | Alternatives Rejected / Deferred | Key Quantitative / Behavioral Proof |
|---|---|---|---|
| **Disk Quota (`ADR-0004`)** | **`xfs-prjquota` (dual `proj_sys` + `proj_home`)**; `ext4-prjquota` secondary; `soft-du` dev-only | `btrfs` qgroups (sync lag, space amp, no sub-tree split); per-sandbox loop images (exhausts loop devs, breaks cache) | Hard `ENOSPC` (`errno 28`) for blocks & inodes (`ihard`); independent `home`/`upper` isolation; **`9.38 ms` O(1)** query vs `58.82 ms` `du` (`2k` files) |
| **Checkpoint Unit (`ADR-0005`)** | **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + local file index** | Opaque tar / full snapshots | Full `1 GiB`: `21.2 s` (`48.3 MiB/s`, `833` blobs) -> `4 KiB` incr: **`78 ms`** (`3` blobs, **`1.03 MiB` = `0.10%`**); preserves `0/0` whiteout, xattr, sparse (`8 KiB` alloc), hardlink, unicode |
| **Cipher & Dedupe (`ADR-0006`, `ADR-0007`)** | **`XChaCha20-Poly1305`** default (`AES-256-GCM` option); **per-owner HKDF** (`k_id`/`k_enc`/`k_man`) | Cross-tenant convergent dedupe (leaks existence oracles) | Same-owner reuse `12/13` chunks; cross-owner AAD & ciphertext flip rejected immediately |
| **Toolchain Composition (`ADR-0009`)** | **`/opt/strata/toolchains/<name>`** + `/etc/profile.d` | Per-toolchain `apt` layers (collides on `/var/lib/dpkg/status`) | Keeps `lowerdir <= 10` composable with zero `dpkg` collision; `upper/` `apt` stays intact |

---

## 3. Surprises & Non-Obvious Findings Discovered in Phase S0

1. **Kernel whiteout ownership asymmetry (`S007` / `S010`):** Inside an idmapped overlay + `userns` (`uid_base=200000`), files created by guest `root` or `alice` appear on the host as `200000` and `210000`, **except `0/0` char whiteout nodes created by `unlink()`/`rm`**, which VFS leaves owned by host **`0:0`**. Treating whiteouts like normal shifted files corrupts restore ownership.
2. **Ubuntu 24.04 `ping` double failure (`S007` / `S008`):** Dropping `CAP_NET_RAW` causes `execve("/usr/bin/ping")` to fail with `EPERM` before `main()` due to `security.capability = cap_net_raw=ep`; and even keeping `CAP_NET_RAW` fails `SOCK_RAW` inside a child `userns` whose `netns` is owned by `init_user_ns`. Resolved cleanly without `CAP_NET_RAW` via `setcap -r /usr/bin/ping` + `net.ipv4.ping_group_range="0 2147483647"` per netns.
3. **OverlayFS `work/`/`upper/` mismatched XFS project ID hazard (`S009`):** Giving `upper/` (`#30001`) and `work/` (`#30002`) distinct project IDs causes kernel `ovl_workdir` validation / copy-up rename to fail with **`Read-only file system` (`EXDEV`)**. Both directories **MUST** share `proj_sys`.
4. **`mmdebstrap` `fsync` bottleneck on loopback XFS (`S006`):** Building the `153 MiB` Ubuntu 24.04 base took `17m46s` (`1,064.7 s`) without `--dpkgopt='force-unsafe-io'`.
5. **`runsc` silent `--overlay2=root:self` write diversion (`S008`):** Without explicit `--overlay2=none`, `runsc` intercepts `/` in a private internal store and leaves host `upper/` empty; additionally `--network=sandbox` leaves `<runsc-root>/null-netns` mounted after `runsc delete -force`, and `su - alice -c 'sudo -n id'` fails.
6. **`fastcdc-go v0.2.0` package-global `table` race (`S010`):** Calling `fastcdc.NewChunker` with custom sizes mutates a package-level lookup array. Production `S052` must isolate or replace this with a race-free implementation.
7. **`du` double-counting & Ubuntu 24.04 `apparmor_restrict_unprivileged_userns` (`S005` / `S006`):** `du` across merged `rootfs/` multiplies lowerdir disk usage across `N` sandboxes (`3.0 GiB` phantom sum at `N=20`), and Ubuntu 24.04 blocks unprivileged `unshare --user` while allowing direct root `/proc/<pid>/{uid_map,gid_map}` configuration (unlike `newuidmap`).

---

## 4. Commit Plan Scope Amendments (`AGENTS.md` §19, Enacted via ADRs)

Per `AGENTS.md` §0.4–0.5, the original commit table in `AGENTS.md` §19 is **preserved unmodified**; the following plan IDs carry explicit refined scope or invariants derived from `ADR-0001`–`ADR-0009`:

| Plan ID | Scope Refinement / Amendment | Governing ADR / Spike |
|---|---|---|
| **`S018`** (`host` / `doctor`) | Verify kernel `>= 5.19` idmapped-overlay support (`>= 6.1` target), XFS `prjquota` accounting+enforcement ON (warn/reject `btrfs`/`soft-du`), `net.ipv4.ip_forward`, and unencrypted `STRATA_DATA_DIR`. | ADR-0001, ADR-0003, ADR-0004 · `S005`, `S009` |
| **`S023`** (`imagebuild`) | Pass `--dpkgopt='force-unsafe-io'` to `mmdebstrap` during scratch layer builds followed by a single host `sync` before sealing SHA-256 digests (`17m46s` loopback XFS bottleneck mitigation). | ADR-0009 · `S006` |
| **`S025`** (`images` base) | Run `setcap -r /usr/bin/ping` in the `ubuntu-24.04` base recipe so ICMP works cleanly without `CAP_NET_RAW`. | ADR-0001, ADR-0009 · `S007`, `S008` |
| **`S029`** (`overlay`) | `chown(uid_base, uid_base)` on newly created `upper/` and `work/`, idmap lower layers (`X-mount.idmap`), and **enforce identical XFS `proj_sys` ID on both `upper/` and `work/`** to prevent OverlayFS `EXDEV` `Read-only file system`. | ADR-0003, ADR-0004 · `S007`, `S009` |
| **`S030`** (`sandbox`) & **`S032`** (`oci`) | Always generate and bind-mount `/etc/hosts` (`127.0.1.1 <hostname>`) alongside `/etc/hostname` and `/etc/resolv.conf` so `sudo` resolves locally inside minbase images. | ADR-0001 · `S007` |
| **`S031`** (`userns`) | Configure subid mappings via OCI `uidMappings`/`gidMappings` or direct `/proc/<pid>/{setgroups,uid_map,gid_map}` writes (do not invoke `newuidmap` as root; account for Ubuntu `apparmor_restrict_unprivileged_userns=1`). | ADR-0003 · `S005`, `S007` |
| **`S033`** (`runtime`) | Primary driver: `crun` (`runc` compatible). Optional `runsc` driver MUST pass `--overlay2=none` + `--detach`, unmount lingering `<runsc-root>/null-netns` on delete, and surface `sudo`/UID caveats. | ADR-0001 · `S007`, `S008` |
| **`S037`** (`net`) | Ensure host `net.ipv4.ip_forward=1` and configure `net.ipv4.ping_group_range="0 2147483647"` per sandbox `netns` from `init_user_ns`. | ADR-0001 · `S005`, `S007` |
| **`S042`** (`disk`) & **`S069`** (`usage`) | Reserve **two XFS project IDs per sandbox** (`proj_sys` for `upper+work`, `proj_home` for `home`), handle **`errno=28 (ENOSPC)`** for both block and inode exhaustion, and query usage O(1) via `quotactl` (`soft-du` dev-only scanning `upper/+home/`, never merged `rootfs/`). | ADR-0004, ADR-0008 · `S006`, `S009` |
| **`S052`** (`chunker`) | Use a concurrency-safe FastCDC implementation (`256K/1M/4M`) avoiding `fastcdc-go v0.2.0`'s mutable package-global lookup table under concurrent sandboxes. | ADR-0005 · `S010` |
| **`S053` / `S054` / `S056`** (`manifest` / `snapshot` / `restore`) | Unmap/remap UID/GID using `uid_base` (`0 <= id < 65536`), explicitly handle `0/0` char whiteouts as `KindWhiteout` (`UID=0, GID=0`, skip `lchown` on restore), and skip zero 4 KiB blocks + `Truncate(size)` to keep sparse holes intact. | ADR-0003, ADR-0005 · `S007`, `S010` |
