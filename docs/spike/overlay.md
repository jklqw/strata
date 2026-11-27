# Shared-Lower OverlayFS Density Spike (`S006`)

> **Date:** 2026-11-27
> **Producer:** [`spikes/s006-overlay/run.sh`](../../spikes/s006-overlay/run.sh) · **Raw output:** [`docs/spike/raw/s006-overlay.txt`](raw/s006-overlay.txt)
> **Environment:** `strata-dev` VM (Ubuntu 24.04.5 LTS, kernel `6.8.0-147-generic`, 4 vCPU, 7,936 MiB RAM, 20 GiB XFS loopback `/var/lib/strata`)
> **Base layer:** Real Ubuntu 24.04 (`noble`) `minbase` rootfs built via `mmdebstrap` with `apt, ca-certificates, curl, iproute2, iputils-ping, netbase, passwd, procps, python3, sudo` (`8,328` filesystem entries, `153 MiB` on disk, `142,824,531` apparent bytes).

## Verdict: Shared Lower Is **PROVEN**

Multiple sandboxes sharing one read-only Ubuntu 24.04 `lowerdir` via OverlayFS (`redirect_dir=off,metacopy=off,index=off,xino=off`) share **one single copy on disk** and **one single copy of file/executable pages in the Linux kernel page cache**:

1. **Page cache (`Cached` in `/proc/meminfo`) is O(1) with `N` under shared OverlayFS:**
   - **Shared-lower:** `Cached` rises `+78,848 kB` (`+77.0 MiB`) from `N=0 -> 1` when loading Python, shared libraries, and ~15 MiB of binaries/stdlib, then rises by only **`+2,460 kB` (`+2.4 MiB`) total** across 19 more sandboxes (`N=1 -> 20`).
   - **Full-copy baseline (`cp -a --reflink=never`):** `Cached` scales linearly with `N`, reaching **`6,809,420 kB` (`6.49 GiB`)** at `N=20` (`35.8x` the OverlayFS cached footprint).
2. **Process `PSS` vs `RSS` (`smaps_rollup`) proves shared physical pages:**
   - At `N=20`, **Shared-lower** processes average `20,913 kB` `RSS` (`11,090 kB` `Shared_Clean` + `9,819 kB` `Private_Dirty` heap + **`3.2 kB` `Private_Clean`**) -> **`10,418.5 kB` (`10.2 MiB`) `PSS` per sandbox**.
   - At `N=20`, **Full-copy** processes average `21,663 kB` `RSS` (`4.0 kB` `Shared_Clean` + `9,819 kB` `Private_Dirty` + **`11,840 kB` `Private_Clean`**) -> **`21,659.0 kB` (`21.2 MiB`) `PSS` per sandbox** (`2.08x` higher per-process memory for bare Python alone; the ratio widens proportionally as larger shared libraries/toolchains are mapped).
   - **Mapped inode mechanism (`xino=off`):** `/proc/<pid>/maps` shows distinct per-mount overlay superblock `dev` IDs (`00:2f`, `00:31`, `00:34`, ...) alongside the **exact same lower inode number** (`ino=35651749` for `libc.so.6`, `ino=8389014` for `python3.12`), because the kernel's `ovl_mmap` delegates directly to the underlying lower `struct file`.
3. **Host memory & disk density:**
   - **Memory delta (`N=0 -> 20`):** Shared-lower increases `free -m` `used` by **`303 MiB`** (`15.1 MiB/sandbox`, of which `~9.6 MiB` is Python's writable heap + kernel slab/overlay overhead) and `Cached` by **`+79 MiB`**. Note that kernel `Slab` grew by `+95.6 MiB` (`+4.8 MiB/sandbox`) at `N=20` due to per-mount dentry/inode caches.
   - **Disk usage (`df -BM /var/lib/strata`):** Shared-lower consumes **`0 MiB`** of additional XFS blocks from `N=0` to `N=20` (`582 MiB` flat). Full-copy consumes **`+3,130 MiB` (`+3.06 GiB`)** of XFS blocks at `N=20`.
   - **Accounting caveat:** Running `du -sh` across the merged `rootfs/` directories traverses the overlay stack and double-counts `lowerdir` (`3.0 GiB` logical sum at `N=20`), so `stratad` disk accounting **MUST** measure `upper/` + `home/` or XFS `prjquota` IDs directly, never `rootfs/`.

## Comparison Summary (`N = 0, 1, 10, 20`)

| Metric | Mode | `N = 0` | `N = 1` | `N = 10` | `N = 20` | Scaling (`N=0 -> 20`) |
|---|---|---:|---:|---:|---:|---|
| `/proc/meminfo` `Cached` (kB) | Shared OverlayFS | 108,912 | 187,760 | 189,960 | **190,220** | **+81,308 kB (+79 MiB)** |
| `/proc/meminfo` `Cached` (kB) | Full Copy | 106,516 | 746,536 | 3,616,188 | **6,809,420** | **+6,702,904 kB (+6.39 GiB)** |
| `/proc/meminfo` `Mapped` (kB) | Shared OverlayFS | 105,012 | 115,864 | 116,988 | **117,032** | **+12,020 kB** |
| `/proc/meminfo` `Mapped` (kB) | Full Copy | 105,028 | 116,728 | 223,328 | **341,752** | **+236,724 kB (19.7x)** |
| `free -m` `used` (MiB) | Shared OverlayFS | 392 | 445 | 554 | **695** | **+303 MiB** |
| `free -m` `used` (MiB) | Full Copy | 386 | 476 | 785 | **1,047** | **+661 MiB** |
| `free -m` `buff/cache` (MiB) | Shared OverlayFS | 120 | 207 | 220 | **289** | **+169 MiB** |
| `free -m` `buff/cache` (MiB) | Full Copy | 118 | 771 | 3,733 | **7,028** | **+6,910 MiB** |
| `avg PSS` per sandbox (kB) | Shared OverlayFS | — | 20,640 | 11,009 | **10,419** | Amortized shared text/libs |
| `avg PSS` per sandbox (kB) | Full Copy | — | 21,664 | 21,663 | **21,659** | Zero page-cache sharing |
| `avg Shared_Clean` (kB) | Shared OverlayFS | — | 4 | 11,040 | **11,090** | Shared across all `N` |
| `avg Shared_Clean` (kB) | Full Copy | — | 4 | 4 | **4** | No cross-sandbox sharing |
| XFS `df -BM` `Used` (MiB) | Shared OverlayFS | 582 | 582 | 582 | **582** | **+0 MiB** |
| XFS `df -BM` `Used` (MiB) | Full Copy | 582 | 738 | 2,147 | **3,712** | **+3,130 MiB** |

### Base Build Note (`S023` Operational Input)

Building the `153 MiB` Ubuntu 24.04 `minbase` rootfs on loopback XFS via `mmdebstrap` took `17m46s` (`1,064.7s`), dominated by per-package `dpkg` `fsync(2)` flushes inside the loopback image rather than network I/O. In `S023` (`imagebuild`), pass `--dpkgopt='force-unsafe-io'` to `mmdebstrap` during non-atomic scratch rootfs construction followed by a single `sync` before sealing the layer.

## Commands Used

```bash
# Build real Ubuntu 24.04 base layer inside strata-dev VM:
./scripts/vm.sh exec sudo mmdebstrap --variant=minbase \
  --aptopt='Acquire::Retries "5";' \
  --aptopt='Acquire::http::Timeout "30";' \
  --components="main universe" \
  --include="apt,ca-certificates,curl,iproute2,iputils-ping,netbase,passwd,procps,python3,sudo" \
  noble /var/lib/strata/spike-base/ubuntu-24.04 http://mirrors.edge.kernel.org/ubuntu

# Execute S006 density & page-cache benchmark inside strata-dev VM:
./scripts/vm.sh exec sudo bash /workspace/strata/spikes/s006-overlay/run.sh
```

---

## Raw Measurements (2026-11-27 06:56:47Z)

- Hostname: `lima-strata-dev`
- Kernel: `6.8.0-147-generic`
- Base rootfs: `/var/lib/strata/spike-base/ubuntu-24.04` (built via `mmdebstrap`, `8328` entries, `153M`)
- Overlay options: `redirect_dir=off,metacopy=off,index=off,xino=off`

### Scenario A: Shared Lower OverlayFS (`N = 0, 1, 10, 20`)

#### Snapshot: mode=shared-lower N=0
```text
--- free -m ---
               total        used        free      shared  buff/cache   available
Mem:            7936         392        7624           1         120        7543
Swap:              0           0           0
--- /proc/meminfo (selected) ---
MemTotal:        8126792 kB
MemFree:         7807376 kB
MemAvailable:    7724880 kB
Buffers:            1472 kB
Cached:           108912 kB
SwapCached:            0 kB
Active:           150228 kB
Inactive:           8548 kB
AnonPages:         75916 kB
Mapped:           105012 kB
Shmem:              1120 kB
Slab:              74840 kB
SReclaimable:      13380 kB
--- disk usage (/var/lib/strata/spike-s006/shared) ---
153M	/var/lib/strata/spike-base/ubuntu-24.04
0	/var/lib/strata/spike-s006/shared
0	/var/lib/strata/spike-s006/shared
Filesystem     1M-blocks  Used Available Use% Mounted on
/dev/loop0        20416M  582M    19835M   3% /var/lib/strata
```

#### Snapshot: mode=shared-lower N=1
```text
--- free -m ---
               total        used        free      shared  buff/cache   available
Mem:            7936         445        7522           1         207        7490
Swap:              0           0           0
--- /proc/meminfo (selected) ---
MemTotal:        8126792 kB
MemFree:         7703312 kB
MemAvailable:    7670616 kB
Buffers:            2356 kB
Cached:           187760 kB
SwapCached:            0 kB
Active:           176224 kB
Inactive:          72360 kB
AnonPages:         85628 kB
Mapped:           115864 kB
Shmem:              1120 kB
Slab:              83748 kB
SReclaimable:      22024 kB
--- /proc/<pid>/smaps_rollup aggregate (N=1) ---
live_pids=1
total_Rss_kB=20644  avg_per_sandbox_kB=20644.0
total_Pss_kB=20640  avg_per_sandbox_kB=20640.0
total_Shared_Clean_kB=4  avg_per_sandbox_kB=4.0
total_Shared_Dirty_kB=0  avg_per_sandbox_kB=0.0
total_Private_Clean_kB=10824  avg_per_sandbox_kB=10824.0
total_Private_Dirty_kB=9816  avg_per_sandbox_kB=9816.0
total_Swap_kB=0  avg_per_sandbox_kB=0.0
distinct_mapped_binary_identities=2
  sample_map dev=00:2f ino=35651749 path=/var/lib/strata/spike-s006/shared/sbx-1/rootfs/usr/lib/x86_64-linux-gnu/libc.so.6
  sample_map dev=00:2f ino=8389014 path=/var/lib/strata/spike-s006/shared/sbx-1/rootfs/usr/bin/python3.12
--- disk usage (/var/lib/strata/spike-s006/shared) ---
153M	/var/lib/strata/spike-base/ubuntu-24.04
153M	/var/lib/strata/spike-s006/shared
142824679	/var/lib/strata/spike-s006/shared
Filesystem     1M-blocks  Used Available Use% Mounted on
/dev/loop0        20416M  582M    19835M   3% /var/lib/strata
```

#### Snapshot: mode=shared-lower N=10
```text
--- free -m ---
               total        used        free      shared  buff/cache   available
Mem:            7936         554        7405           1         220        7381
Swap:              0           0           0
--- /proc/meminfo (selected) ---
MemTotal:        8126792 kB
MemFree:         7583072 kB
MemAvailable:    7559096 kB
Buffers:            3556 kB
Cached:           189960 kB
SwapCached:            0 kB
Active:           266072 kB
Inactive:          74216 kB
AnonPages:        174160 kB
Mapped:           116988 kB
Shmem:              1120 kB
Slab:              95572 kB
SReclaimable:      32740 kB
--- /proc/<pid>/smaps_rollup aggregate (N=10) ---
live_pids=10
total_Rss_kB=208780  avg_per_sandbox_kB=20878.0
total_Pss_kB=110087  avg_per_sandbox_kB=11008.7
total_Shared_Clean_kB=110396  avg_per_sandbox_kB=11039.6
total_Shared_Dirty_kB=0  avg_per_sandbox_kB=0.0
total_Private_Clean_kB=184  avg_per_sandbox_kB=18.4
total_Private_Dirty_kB=98200  avg_per_sandbox_kB=9820.0
total_Swap_kB=0  avg_per_sandbox_kB=0.0
distinct_mapped_binary_identities=20
  sample_map dev=00:2f ino=35651749 path=/var/lib/strata/spike-s006/shared/sbx-1/rootfs/usr/lib/x86_64-linux-gnu/libc.so.6
  sample_map dev=00:2f ino=8389014 path=/var/lib/strata/spike-s006/shared/sbx-1/rootfs/usr/bin/python3.12
  sample_map dev=00:31 ino=35651749 path=/var/lib/strata/spike-s006/shared/sbx-2/rootfs/usr/lib/x86_64-linux-gnu/libc.so.6
  sample_map dev=00:31 ino=8389014 path=/var/lib/strata/spike-s006/shared/sbx-2/rootfs/usr/bin/python3.12
  sample_map dev=00:34 ino=35651749 path=/var/lib/strata/spike-s006/shared/sbx-3/rootfs/usr/lib/x86_64-linux-gnu/libc.so.6
  sample_map dev=00:34 ino=8389014 path=/var/lib/strata/spike-s006/shared/sbx-3/rootfs/usr/bin/python3.12
--- disk usage (/var/lib/strata/spike-s006/shared) ---
153M	/var/lib/strata/spike-base/ubuntu-24.04
1.5G	/var/lib/strata/spike-s006/shared
1428246790	/var/lib/strata/spike-s006/shared
Filesystem     1M-blocks  Used Available Use% Mounted on
/dev/loop0        20416M  582M    19835M   3% /var/lib/strata
```

#### Snapshot: mode=shared-lower N=20
```text
--- free -m ---
               total        used        free      shared  buff/cache   available
Mem:            7936         695        7230           1         289        7240
Swap:              0           0           0
--- /proc/meminfo (selected) ---
MemTotal:        8126792 kB
MemFree:         7403648 kB
MemAvailable:    7414748 kB
Buffers:            3600 kB
Cached:           190220 kB
SwapCached:            0 kB
Active:           364488 kB
Inactive:          74560 kB
AnonPages:        272240 kB
Mapped:           117032 kB
Shmem:              1120 kB
Slab:             172736 kB
SReclaimable:     102208 kB
--- /proc/<pid>/smaps_rollup aggregate (N=20) ---
live_pids=20
total_Rss_kB=418260  avg_per_sandbox_kB=20913.0
total_Pss_kB=208371  avg_per_sandbox_kB=10418.5
total_Shared_Clean_kB=221808  avg_per_sandbox_kB=11090.4
total_Shared_Dirty_kB=0  avg_per_sandbox_kB=0.0
total_Private_Clean_kB=64  avg_per_sandbox_kB=3.2
total_Private_Dirty_kB=196388  avg_per_sandbox_kB=9819.4
total_Swap_kB=0  avg_per_sandbox_kB=0.0
distinct_mapped_binary_identities=40
  sample_map dev=00:2f ino=35651749 path=/var/lib/strata/spike-s006/shared/sbx-1/rootfs/usr/lib/x86_64-linux-gnu/libc.so.6
  sample_map dev=00:2f ino=8389014 path=/var/lib/strata/spike-s006/shared/sbx-1/rootfs/usr/bin/python3.12
  sample_map dev=00:31 ino=35651749 path=/var/lib/strata/spike-s006/shared/sbx-2/rootfs/usr/lib/x86_64-linux-gnu/libc.so.6
  sample_map dev=00:31 ino=8389014 path=/var/lib/strata/spike-s006/shared/sbx-2/rootfs/usr/bin/python3.12
  sample_map dev=00:34 ino=35651749 path=/var/lib/strata/spike-s006/shared/sbx-3/rootfs/usr/lib/x86_64-linux-gnu/libc.so.6
  sample_map dev=00:34 ino=8389014 path=/var/lib/strata/spike-s006/shared/sbx-3/rootfs/usr/bin/python3.12
--- disk usage (/var/lib/strata/spike-s006/shared) ---
153M	/var/lib/strata/spike-base/ubuntu-24.04
3.0G	/var/lib/strata/spike-s006/shared
2856493580	/var/lib/strata/spike-s006/shared
Filesystem     1M-blocks  Used Available Use% Mounted on
/dev/loop0        20416M  582M    19835M   3% /var/lib/strata
```

### Scenario B: Independent Full-Copy Baseline (`N = 0, 1, 10, 20`)

#### Snapshot: mode=full-copy N=0
```text
--- free -m ---
               total        used        free      shared  buff/cache   available
Mem:            7936         386        7632           1         118        7550
Swap:              0           0           0
--- /proc/meminfo (selected) ---
MemTotal:        8126792 kB
MemFree:         7815220 kB
MemAvailable:    7731376 kB
Buffers:            1308 kB
Cached:           106516 kB
SwapCached:            0 kB
Active:           150900 kB
Inactive:           5968 kB
AnonPages:         76560 kB
Mapped:           105028 kB
Shmem:              1120 kB
Slab:              75204 kB
SReclaimable:      13252 kB
--- disk usage (/var/lib/strata/spike-s006/fullcopy) ---
153M	/var/lib/strata/spike-base/ubuntu-24.04
0	/var/lib/strata/spike-s006/fullcopy
0	/var/lib/strata/spike-s006/fullcopy
Filesystem     1M-blocks  Used Available Use% Mounted on
/dev/loop0        20416M  582M    19835M   3% /var/lib/strata
```

#### Snapshot: mode=full-copy N=1
```text
--- free -m ---
               total        used        free      shared  buff/cache   available
Mem:            7936         476        6936           1         771        7459
Swap:              0           0           0
--- /proc/meminfo (selected) ---
MemTotal:        8126792 kB
MemFree:         7103296 kB
MemAvailable:    7638580 kB
Buffers:            1916 kB
Cached:           746536 kB
SwapCached:            0 kB
Active:           161436 kB
Inactive:         646120 kB
AnonPages:         86476 kB
Mapped:           116728 kB
Shmem:              1120 kB
Slab:             120412 kB
SReclaimable:      41432 kB
--- /proc/<pid>/smaps_rollup aggregate (N=1) ---
live_pids=1
total_Rss_kB=21668  avg_per_sandbox_kB=21668.0
total_Pss_kB=21664  avg_per_sandbox_kB=21664.0
total_Shared_Clean_kB=4  avg_per_sandbox_kB=4.0
total_Shared_Dirty_kB=0  avg_per_sandbox_kB=0.0
total_Private_Clean_kB=11844  avg_per_sandbox_kB=11844.0
total_Private_Dirty_kB=9820  avg_per_sandbox_kB=9820.0
total_Swap_kB=0  avg_per_sandbox_kB=0.0
distinct_mapped_binary_identities=2
  sample_map dev=07:00 ino=2110060 path=/var/lib/strata/spike-s006/fullcopy/sbx-1/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=29366514 path=/var/lib/strata/spike-s006/fullcopy/sbx-1/rootfs/usr/lib/x86_64-linux-gnu/libc.so.6
--- disk usage (/var/lib/strata/spike-s006/fullcopy) ---
153M	/var/lib/strata/spike-base/ubuntu-24.04
153M	/var/lib/strata/spike-s006/fullcopy
142824605	/var/lib/strata/spike-s006/fullcopy
Filesystem     1M-blocks  Used Available Use% Mounted on
/dev/loop0        20416M  738M    19679M   4% /var/lib/strata
```

#### Snapshot: mode=full-copy N=10
```text
--- free -m ---
               total        used        free      shared  buff/cache   available
Mem:            7936         785        3728           1        3733        7150
Swap:              0           0           0
--- /proc/meminfo (selected) ---
MemTotal:        8126792 kB
MemFree:         3816968 kB
MemAvailable:    7321620 kB
Buffers:            3688 kB
Cached:          3616188 kB
SwapCached:            0 kB
Active:           251204 kB
Inactive:        3515988 kB
AnonPages:        174924 kB
Mapped:           223328 kB
Shmem:              1120 kB
Slab:             400428 kB
SReclaimable:     203308 kB
--- /proc/<pid>/smaps_rollup aggregate (N=10) ---
live_pids=10
total_Rss_kB=216668  avg_per_sandbox_kB=21666.8
total_Pss_kB=216628  avg_per_sandbox_kB=21662.8
total_Shared_Clean_kB=40  avg_per_sandbox_kB=4.0
total_Shared_Dirty_kB=0  avg_per_sandbox_kB=0.0
total_Private_Clean_kB=118444  avg_per_sandbox_kB=11844.4
total_Private_Dirty_kB=98184  avg_per_sandbox_kB=9818.4
total_Swap_kB=0  avg_per_sandbox_kB=0.0
distinct_mapped_binary_identities=20
  sample_map dev=07:00 ino=2110060 path=/var/lib/strata/spike-s006/fullcopy/sbx-1/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=2168419 path=/var/lib/strata/spike-s006/fullcopy/sbx-3/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=2169498 path=/var/lib/strata/spike-s006/fullcopy/sbx-5/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=2170513 path=/var/lib/strata/spike-s006/fullcopy/sbx-7/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=2287240 path=/var/lib/strata/spike-s006/fullcopy/sbx-9/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=23080497 path=/var/lib/strata/spike-s006/fullcopy/sbx-2/rootfs/usr/bin/python3.12
--- disk usage (/var/lib/strata/spike-s006/fullcopy) ---
153M	/var/lib/strata/spike-base/ubuntu-24.04
1.5G	/var/lib/strata/spike-s006/fullcopy
1428246050	/var/lib/strata/spike-s006/fullcopy
Filesystem     1M-blocks  Used Available Use% Mounted on
/dev/loop0        20416M 2147M    18270M  11% /var/lib/strata
```

#### Snapshot: mode=full-copy N=20
```text
--- free -m ---
               total        used        free      shared  buff/cache   available
Mem:            7936        1047         171           1        7028        6888
Swap:              0           0           0
--- /proc/meminfo (selected) ---
MemTotal:        8126792 kB
MemFree:          175692 kB
MemAvailable:    7054328 kB
Buffers:            4536 kB
Cached:          6809420 kB
SwapCached:            0 kB
Active:           350824 kB
Inactive:        6708552 kB
AnonPages:        272940 kB
Mapped:           341752 kB
Shmem:              1120 kB
Slab:             676236 kB
SReclaimable:     383136 kB
--- /proc/<pid>/smaps_rollup aggregate (N=20) ---
live_pids=20
total_Rss_kB=433260  avg_per_sandbox_kB=21663.0
total_Pss_kB=433180  avg_per_sandbox_kB=21659.0
total_Shared_Clean_kB=80  avg_per_sandbox_kB=4.0
total_Shared_Dirty_kB=0  avg_per_sandbox_kB=0.0
total_Private_Clean_kB=236804  avg_per_sandbox_kB=11840.2
total_Private_Dirty_kB=196376  avg_per_sandbox_kB=9818.8
total_Swap_kB=0  avg_per_sandbox_kB=0.0
distinct_mapped_binary_identities=40
  sample_map dev=07:00 ino=2110060 path=/var/lib/strata/spike-s006/fullcopy/sbx-1/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=2168419 path=/var/lib/strata/spike-s006/fullcopy/sbx-3/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=2169498 path=/var/lib/strata/spike-s006/fullcopy/sbx-5/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=2170513 path=/var/lib/strata/spike-s006/fullcopy/sbx-7/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=2287240 path=/var/lib/strata/spike-s006/fullcopy/sbx-9/rootfs/usr/bin/python3.12
  sample_map dev=07:00 ino=23080497 path=/var/lib/strata/spike-s006/fullcopy/sbx-2/rootfs/usr/bin/python3.12
--- disk usage (/var/lib/strata/spike-s006/fullcopy) ---
153M	/var/lib/strata/spike-base/ubuntu-24.04
3.0G	/var/lib/strata/spike-s006/fullcopy
2856492100	/var/lib/strata/spike-s006/fullcopy
Filesystem     1M-blocks  Used Available Use% Mounted on
/dev/loop0        20416M 3712M    16705M  19% /var/lib/strata
```
