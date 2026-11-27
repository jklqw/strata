# Runtime B Prototype: gVisor `runsc` over Host OverlayFS (`S008`)

> **Date:** 2026-11-27
> **Producer:** [`spikes/s008-runtime-b/run.sh`](../../spikes/s008-runtime-b/run.sh) · **Raw output:** [`docs/spike/raw/s008-runtime-b.txt`](raw/s008-runtime-b.txt)
> **Environment:** `strata-dev` VM (Ubuntu 24.04.5 LTS, kernel `6.8.0-147-generic`, `runsc version release-20261123.1`, platform `systrap`, XFS `/var/lib/strata`)
> **Architecture tested:** Host `mount -t overlay -o lowerdir=<base>,upperdir=<upper>,workdir=<work>,redirect_dir=off,metacopy=off,index=off,xino=off <rootfs>` -> `runsc --network=sandbox --overlay2=none` (`directfs` / `lisafs`).

## Executive Summary

- **Viability:** **CONDITIONAL PASS (secondary/alternative driver per ADR-0001).** With `--overlay2=none`, `runsc` runs Ubuntu 24.04 workloads (`apt-get`, `curl`, `useradd`, copy-up, hardlinks, `0/0` whiteouts, `trusted.overlay.opaque` dirs) directly on host OverlayFS and preserves shared host lower page cache across sandboxes.
- **Blocking / noteworthy compatibility & operational gaps vs `crun` (`S007`):**
  1. **Default `--overlay2=root:self` breaks Strata's storage model:** Without `--overlay2=none`, `runsc` intercepts `/` in a private internal filestore so **all writes bypass host `upper/`** (checkpointing and host-side `sbx/upper` stay empty). Strata's `runsc` driver **MUST** pass `--overlay2=none`.
  2. **`sudo` fails for unprivileged users (`SUDO_EXIT=1`):** Inside both `--overlay2=root:self` and `--overlay2=none` (`directfs`), `alice` running `sudo -n id` failed with:
     `sudo: effective uid is not 0, is /usr/bin/sudo on a file system with the 'nosuid' option set or an NFS file system without root privileges?`
     This conflicts with §9.3 (`strata-init` passwordless `sudo`) unless investigated further or replaced by a daemon-mediated root helper.
  3. **`ping` fails on file capabilities (`RUNSC_PING_EXIT=128`):** `failed to update creds with file privileges: operation not permitted` — confirms base-layer `setcap -r /usr/bin/ping` (`S025`) is required for `runsc` as well.
  4. **Memory overhead:** Each idle `runsc` sandbox adds **`~14.2 MiB PSS`** (`3` host processes: `gofer`, `sandbox`, `fd-parking`) and **`+6.6 MiB` `Shmem`** for Sentry guest memory (`+19.6 MiB` `free -m used` per sandbox at `N=10` vs `+15.1 MiB` at `N=20` for `crun`), though host lower page cache (`Cached - Shmem`) **still shares cleanly** (`+1.17 MiB` across `N=1 -> 10`).
  5. **Host `null-netns` mount leak risk & CLI flags:** `runsc` uses `--detach` (not `-d`), and `--network=sandbox` mounts `nsfs` at `<runsc-root>/null-netns` that persists across `runsc delete -force` (`EBUSY` on `rm -rf`).
  6. **Unshifted host `upper/` UIDs:** Without an outer host `userns`, `runsc --overlay2=none` writes `uid=0` / `uid=10000` directly into host `upper/`.

## Comparative Matrix (`runsc` vs `crun`)

| Metric / Capability | Runtime A: `crun 1.14.1` (`userns` + `idmap`, `S007`/`S008`) | Runtime B: `runsc 20261123.1` (`--overlay2=none`, `S008`) | Notes |
|---|---|---|---|
| `apt-get update && install jq/fio/sysbench` | **PASS** (< 5 s for `jq`) | **PASS** (~7.5 min for 40 pkgs incl. `fio`/`sysbench`) | Gofer/directfs per-file `dpkg` `fsync` RPCs are slow on loopback XFS |
| `useradd -m -u 10000 alice` | **PASS** | **PASS** | UID/GID `10000:10000` written cleanly to `upper/home/alice` |
| `su - alice -c 'sudo -n id'` | **PASS** (`uid=0(root)`) | **FAIL** (`effective uid is not 0`, exit `1`) | Gap for §9.3 non-root `sudo` inside sandbox |
| `curl` HTTPS egress | **PASS** (`HTTP/2 200`) | **PASS** (`HTTP/2 200`) | Works cleanly under `--network=sandbox` |
| `ping` (default Ubuntu fcaps) | **FAIL** (`EPERM`) -> **PASS** with `setcap -r` + `ping_group_range` | **FAIL** (`failed to update creds with file privileges`, exit `128`) | Same fcap cause as `crun` |
| Copy-up, hardlinks, `0/0` whiteout, `opaque` dir | **PASS** (`uid=200000..`, whiteout `0:0`) | **PASS** (`uid=0..`, `trusted.overlay.opaque="y"`, whiteout `0:0`) | Both preserve overlayfs checkpoint primitives |
| `sysbench cpu` (`events/s`) | `378.05` | `378.42` | **1.00x** (native execution in `systrap`) |
| `fio` 4K seq write + `end_fsync` (`64 MiB`) | `26.2 MiB/s` (`2,440 ms`) | `37.4 MiB/s` (`1,709 ms`) | Sentry buffers sequential writes until final `fsync` |
| `fio` 4K randread (`64 MiB`) | `144 MiB/s` (`443 ms`) | `525 MiB/s` (`122 ms`) | Read served from Sentry's internal page cache |
| `50,000 stat(/etc/os-release)` | `0.228 s` (`4.56 us/stat`) | `0.361 s` (`7.22 us/stat`) | Under default `--overlay2=root:self`: `0.711 s` (`14.22 us/stat`) |
| Page-cache sharing (`N=0 -> 1 -> 10`) | **PROVEN** (`Cached +2.2 MiB` `N=1->10`, `S006`) | **PROVEN on host** (`Cached - Shmem`: `217.5 -> 218.7 MiB`, `+1.17 MiB` `N=1->10`) | `runsc` also allocates `+6.6 MiB/sandbox` guest `Shmem` |
| Per-sandbox memory (`free -m used`, `N=10`) | ~`16.2 MiB/sbx` (`N=10`, `S006`) | `19.6 MiB/sbx` (`+196 MiB` total at `N=10`) | `crun` uses 20-35% less host RAM at idle |
| Per-sandbox `PSS` (`N=10`, `smaps_rollup`) | `11.0 MiB` (`N=10`, `S006`) | `14.5 MiB` (`145,007 kB / 10`; `N=1`: `48.3 MiB`) | `3` host processes/sandbox (`373.4 MiB` `Shared_Clean`) |
| Warm startup (`min / p50 / p95 / max`) | `19.7 / 21.7 / 23.2 / 23.9 ms` (`S007`) | `48.1 / 54.1 / 58.9 / 229.1 ms` | Both **>50x faster** than the `<= 3,000 ms` NFR |
| Isolation boundary | Linux kernel `userns` + seccomp + caps + cgroup + nft | User-space gVisor Sentry kernel (`systrap`) | Strongest syscall surface reduction; breaks `sudo`/host-UID shift |

## Default `--overlay2=root:self` Finding (Observation Before `--overlay2=none`)

When `runsc` was first invoked without `--overlay2=none` (`spikes/s008-runtime-b/run.sh` before adding `--overlay2=none`):
- `apt-get install jq fio sysbench`, `useradd alice`, copy-up, and whiteout commands appeared to succeed inside gVisor (`inotify`/guest inode `1061`), **but host `${SBX}/upper/` remained 100% empty** (`etc/passwd: (missing in upper)`), causing the subsequent `crun` check on `${SBX}/upper` to fail with `executable file sysbench not found`.
- Passing `-d` also fails on `runsc`: `runsc` uses `--detach` (Go `flag` semantics, not `-d`).

## Commands Used

```bash
./scripts/vm.sh exec sudo bash /workspace/strata/spikes/s008-runtime-b/run.sh
```

---

## Raw Measurements (2026-11-27 07:26:13Z, `--overlay2=none`)

- Kernel: `6.8.0-147-generic`
- Runtime: `runsc version release-20261123.1 spec: 1.2.1 `
- Platform: `systrap` (default); network: `--network=sandbox`; rootfs overlay mode: `--overlay2=none`

### 1. Inside-Sandbox Functional Matrix (runsc over host overlay)
```text
uid=0(root) gid=0(root) groups=0(root)
--- ping test ---
executing processes for container: executing command "ping -c 2 -W 2 10.90.0.1" in sandbox: failed to update creds with file privileges: operation not permitted
RUNSC_PING_EXIT=128
--- curl test ---
HTTP/2 200 
server: nginx
date: Fri, 27 Nov 2026 07:26:16 GMT
content-type: text/html; charset=utf-8
vary: Accept-Encoding
--- apt-get update && install jq fio sysbench ---
Setting up libndctl6:amd64 (77-2ubuntu2) ...
Setting up libcryptsetup12:amd64 (2:2.7.0-1ubuntu4) ...
Setting up libpmem1:amd64 (1.13.1-1.1ubuntu2) ...
Setting up libgfrpc0:amd64 (11.1-4build3) ...
Setting up libibverbs1:amd64 (50.0-2build2) ...
Setting up libpmemobj1:amd64 (1.13.1-1.1ubuntu2) ...
Setting up libgfapi0:amd64 (11.1-4build3) ...
Setting up librdmacm1t64:amd64 (50.0-2build2) ...
Setting up librados2 (19.2.0~git20240301.4c76c50-0ubuntu6) ...
Setting up librbd1 (19.2.0~git20240301.4c76c50-0ubuntu6) ...
Setting up fio (3.36-1build2) ...
Processing triggers for libc-bin (2.39-0ubuntu8) ...
jq-1.7
--- useradd + sudo test ---
uid=10000(alice) gid=10000(alice) groups=10000(alice)
sudo: effective uid is not 0, is /usr/bin/sudo on a file system with the 'nosuid' option set or an NFS file system without root privileges?
SUDO_EXIT=1
--- copy-up, hardlink, whiteout, opaque dir tests ---
inside /etc/nsswitch.conf uid=0 gid=0
inside os-release nlink=2 ino=4325726 uid=0 gid=0
inside os-release nlink=2 ino=4325726 uid=0 gid=0
```

### 2. Host-Visible Upper Ownership & Overlay Artifacts (after runsc)
```text
etc/passwd: type=regular file dev=0:0 ino=2109745 nlink=1 uid=0 gid=0 mode=644
etc/shadow: type=regular file dev=0:0 ino=2109747 nlink=1 uid=0 gid=42 mode=640
etc/nsswitch.conf: type=regular file dev=0:0 ino=6291742 nlink=1 uid=0 gid=0 mode=644
etc/os-release: type=symbolic link dev=0:0 ino=6291999 nlink=2 uid=0 gid=0 mode=777
etc/os-release-link: type=symbolic link dev=0:0 ino=6291999 nlink=2 uid=0 gid=0 mode=777
etc/issue.net: type=character special file dev=0:0 ino=6291741 nlink=2 uid=0 gid=0 mode=0
etc/cron.daily: type=directory dev=0:0 ino=10861509 nlink=2 uid=0 gid=0 mode=755
etc/cron.daily/marker: type=regular file dev=0:0 ino=10861510 nlink=1 uid=0 gid=0 mode=644
opt/rootfile.txt: type=regular file dev=0:0 ino=1970 nlink=1 uid=0 gid=0 mode=644
var/tmp/alicedir/a.txt: type=regular file dev=0:0 ino=4335716 nlink=1 uid=10000 gid=10000 mode=664
home/alice: type=directory dev=0:0 ino=37749312 nlink=2 uid=10000 gid=10000 mode=750
--- xattrs on upper/etc/cron.daily ---
getfattr: Removing leading '/' from absolute path names
# file: var/lib/strata/spike-s008/sbx-func/upper/etc/cron.daily
trusted.overlay.opaque="y"
```

### 3. Quick Performance Comparison: runsc (over same rootfs w/ fio+sysbench) vs crun
```text
--- sysbench cpu (runsc) ---
    events per second:   378.42
    total time:                          10.0032s
--- fio 4K seq write + fsync & randread 64MiB (runsc) ---
  WRITE: bw=37.4MiB/s (39.3MB/s), 37.4MiB/s-37.4MiB/s (39.3MB/s-39.3MB/s), io=64.0MiB (67.1MB), run=1709-1709msec
   READ: bw=525MiB/s (550MB/s), 525MiB/s-525MiB/s (550MB/s-550MB/s), io=64.0MiB (67.1MB), run=122-122msec
--- syscall latency microbenchmark: 50000 stat(/etc/os-release) calls (runsc) ---
50000_stat_s=0.361  us_per_stat=7.22
--- sysbench cpu (crun) ---
    events per second:   378.05
    total time:                          10.0025s
--- fio 4K seq write + fsync & randread 64MiB (crun) ---
  WRITE: bw=26.2MiB/s (27.5MB/s), 26.2MiB/s-26.2MiB/s (27.5MB/s-27.5MB/s), io=64.0MiB (67.1MB), run=2440-2440msec
   READ: bw=144MiB/s (151MB/s), 144MiB/s-144MiB/s (151MB/s-151MB/s), io=64.0MiB (67.1MB), run=443-443msec
--- syscall latency microbenchmark: 50000 stat(/etc/os-release) calls (crun) ---
50000_stat_s=0.228  us_per_stat=4.56
```

### 4. runsc Page-Cache Sharing & Memory Density (N = 0, 1, 10)
#### Snapshot: runsc N=0
```text
               total        used        free      shared  buff/cache   available
Mem:            7936         425        7591           1         119        7510
Swap:              0           0           0
MemTotal:        8126792 kB
MemFree:         7773712 kB
MemAvailable:    7690864 kB
Buffers:            1820 kB
Cached:           106848 kB
AnonPages:         73948 kB
Mapped:           105216 kB
Shmem:              1136 kB
```

#### Snapshot: runsc N=1
```text
               total        used        free      shared  buff/cache   available
Mem:            7936         475        7465           7         237        7460
Swap:              0           0           0
MemTotal:        8126792 kB
MemFree:         7644308 kB
MemAvailable:    7640024 kB
Buffers:            3876 kB
Cached:           225224 kB
AnonPages:         82320 kB
Mapped:           157692 kB
Shmem:              7736 kB
runsc_host_procs=3
total_Rss_kB=51136
total_Pss_kB=48346
total_Shared_Clean_kB=1280
total_Private_Dirty_kB=8756
```

#### Snapshot: runsc N=10
```text
               total        used        free      shared  buff/cache   available
Mem:            7936         621        7316          65         300        7315
Swap:              0           0           0
MemTotal:        8126792 kB
MemFree:         7491808 kB
MemAvailable:    7490684 kB
Buffers:            3924 kB
Cached:           285796 kB
AnonPages:        154704 kB
Mapped:           217080 kB
Shmem:             67140 kB
runsc_host_procs=30
total_Rss_kB=503376
total_Pss_kB=145007
total_Shared_Clean_kB=373444
total_Private_Dirty_kB=84844
```

### 5. Warm Startup Latency (20 runs: mount overlay + runsc run --detach --overlay2=none + ready + delete)
```text
samples_ms=229.1,54.4,58.8,49.7,58.1,54.5,53.9,54.3,58.9,54.0,52.4,48.1,51.1,53.5,48.3,53.2,54.0,56.2,55.1,55.4
min_ms=48.1  p50_ms=54.1  p95_ms=58.9  max_ms=229.1  mean_ms=62.7
```
