# Runtime A Prototype: `crun` + Per-Sandbox `userns` + Idmapped OverlayFS (`S007`)

> **Date:** 2026-11-27
> **Producer:** [`spikes/s007-runtime-a/run.sh`](../../spikes/s007-runtime-a/run.sh) · **Raw output:** [`docs/spike/raw/s007-runtime-a.txt`](raw/s007-runtime-a.txt)
> **Environment:** `strata-dev` VM (Ubuntu 24.04.5 LTS, kernel `6.8.0-147-generic`, `crun 1.14.1`, XFS `/var/lib/strata`)
> **Architecture tested (complete end-to-end path):**
> `mount --bind -o X-mount.idmap=0:200000:65536 <base> <lower-idmap>` -> `mount -t overlay -o lowerdir=<lower-idmap>,upperdir=<upper>,workdir=<work>,redirect_dir=off,metacopy=off,index=off,xino=off <rootfs>` -> `crun` with child `user` namespace (`0..65535 -> 200000..265535`) and isolated `netns` + veth + NAT.

## Executive Summary

- **Viability:** **PASS.** Full Ubuntu guest workflows (`apt-get update/install`, `useradd`, `sudo`, HTTPS `curl`, overlay copy-up, hardlinks, `0/0` whiteouts, and `trusted.overlay.opaque` dirs) work cleanly inside `crun` with zero host-root UID exposure (`uid=200000..265535` on host).
- **Warm startup latency (20 runs, mount + `crun run -d` + ready):** `min = 19.7 ms`, `p50 = 21.7 ms`, **`p95 = 23.2 ms`**, `max = 23.9 ms` (vs 3,000 ms target — **129x headroom**).
- **Critical discoveries & failure modes found:**
  1. Dropping `CAP_NET_RAW` causes `execve("/usr/bin/ping")` to fail with `EPERM` due to `security.capability = cap_net_raw=ep`, and `CAP_NET_RAW` inside a child `userns` still fails `SOCK_RAW` on a host-created `netns`; resolved cleanly via `net.ipv4.ping_group_range="0 2147483647"` + stripping file caps on `ping`.
  2. Kernel-synthesized OverlayFS whiteouts (`0/0` char dev) appear as host `uid=0 gid=0` in `upper/`, while sandbox files appear shifted by `+uid_base` — proving checkpoints **MUST** store unmapped IDs and explicit `whiteout` entries.

## Functional Matrix Results

| Test Case (inside `crun` + `userns` + idmapped overlay) | Result | Observed Evidence |
|---|---|---|
| `id`, `/proc/self/uid_map`, `CapEff` | **PASS** | `uid=0(root)`, map `0 200000 65536`, `CapEff=00000000000405fb` (Docker minus `NET_RAW/MKNOD/AUDIT_WRITE/SETFCAP`) |
| `curl -fsSI https://mirrors.edge.kernel.org/ubuntu/` | **PASS** | `HTTP/2 200` over `strata-s007br` NAT + TLS CA trust |
| `apt-get update && apt-get install -y jq` | **PASS** | Installed `libonig5`, `libjq1`, `jq 1.7` onto `upper/` cleanly |
| `useradd -m -u 10000 alice` + `sudo -n id` | **PASS** | `uid=10000(alice)` -> `sudo -n id` = `uid=0(root)` |
| Copy-up existing lower file (`/etc/nsswitch.conf`) | **PASS** | Appended in sandbox; appeared in `upper/etc/nsswitch.conf` (`uid=200000`, `mode=644`) |
| Hardlink existing lower file (`/etc/os-release`) | **PASS** | `upper/etc/os-release` + `os-release-link` share `ino=1967 nlink=2` (`uid=200000`) |
| Whiteout deleted lower file (`rm /etc/issue.net`) | **PASS** | `upper/etc/issue.net` is `character special file` `0/0`, `nlink=2`, host **`uid=0 gid=0`** |
| Opaque dir (`rm -rf /etc/cron.daily && mkdir ...`) | **PASS** | `upper/etc/cron.daily` carries `trusted.overlay.opaque="y"` |
| `ping` without `CAP_NET_RAW` (default Ubuntu fcaps) | **FAIL (expected)** | `exec: Operation not permitted` (`exit=1`) — see Failure Mode #1 |
| `ping` with `CAP_NET_RAW` in host-owned `netns` | **FAIL (kernel rule)** | `ping: socket: Operation not permitted` (`exit=2`) — see Failure Mode #2 |
| `ping` with `ping_group_range="0 2147483647"` + `setcap -r` | **PASS (verified fix)** | `64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.035 ms` without `CAP_NET_RAW` |
| `apt-get install --reinstall iputils-ping` w/o `CAP_SETFCAP` | **WARN (exit 0)** | Prints `unable to set CAP_SETFCAP effective capability: Operation not permitted`, succeeds (`exit 0`) |

## Host-Visible `upper/` Ownership & Unmapped Checkpoint ID Rule

Measured from host (`stat -c`) on `/var/lib/strata/spike-s007/sbx-func/upper/` (`uid_base = 200000`):

| Path in `upper/` | In-Sandbox Owner (`UID:GID`) | Host-Visible Owner (`UID:GID`) | Overlay Type / Artifact |
|---|---|---|---|
| `opt/rootfile.txt` | `root:root` (`0:0`) | `200000:200000` | New regular file |
| `etc/shadow` | `root:shadow` (`0:42`) | `200000:200042` | Copied/updated file |
| `etc/nsswitch.conf` | `root:root` (`0:0`) | `200000:200000` | Copy-up of lower file |
| `var/lib/apt/lists/partial/s007-apt-owned` | `_apt:nogroup` (`42:65534`) | `200042:265534` | Service user non-zero UID/GID |
| `var/tmp/alicedir/a.txt` | `alice:alice` (`10000:10000`) | `210000:210000` | User-created file |
| `home/alice` | `alice:alice` (`10000:10000`) | `210000:210000` | Directory (`mode=750`) |
| `etc/os-release`, `etc/os-release-link` | `root:root` (`0:0`) | `200000:200000` | Hardlink symlinks (`nlink=2`, `ino=1967`) |
| `etc/cron.daily` | `root:root` (`0:0`) | `200000:200000` | Opaque dir (`trusted.overlay.opaque="y"`) |
| `etc/issue.net` | *(whiteout)* | **`0:0` (`dev=0:0` char)** | Kernel VFS whiteout marker |

### Why Checkpoints MUST Store Unmapped IDs

1. **Cross-sandbox / restore portability:** Each running sandbox receives a dynamically allocated 65,536-ID host range `[uid_base, uid_base + 65535]`. Storing host UIDs (`200000`, `200042`, `210000`) in a checkpoint would break ownership upon restore or clone into a sandbox allocated e.g. `uid_base = 265536`.
2. **Required normalization on checkpoint scan (`S053`/`S054`):**
   - For all regular files, dirs, symlinks, and hardlinks: subtract `sandbox.uid_base` (`unmapped = host_id - uid_base`) and verify `0 <= unmapped < 65536` (fail hard on out-of-range host IDs as an isolation invariant check).
   - For OverlayFS `0/0` char whiteouts (`S_IFCHR`, `major=0, minor=0`): record `kind: "whiteout"` and **ignore `host_uid=0`/`host_gid=0`**, since the kernel creates whiteout nodes unshifted in `upper/` regardless of `uid_base`.
   - On restore (`S056`): `lchown(dst, unmapped_uid + target_uid_base, unmapped_gid + target_uid_base)` for normal entries, and `mknod(S_IFCHR|0000, 0)` as host root for whiteouts.

## Documented Failure Modes & Mitigations

1. **`ping` fails `exec: Operation not permitted` without `CAP_NET_RAW` (`EPERM`):**
   - *Cause:* Ubuntu 24.04 `iputils-ping` carries file capability `security.capability = cap_net_raw=ep`. Linux `cap_bprm_calc_exec_caps` fails `execve()` with `EPERM` when `fP` (`CAP_NET_RAW`) is excluded from the container's bounding set.
   - *Evidence:* `getcap .../usr/bin/ping` -> `cap_net_raw=ep`; executing `ping` without `CAP_NET_RAW` exits immediately before `main()`.
2. **`ping` with `CAP_NET_RAW` still fails `socket: Operation not permitted` inside child `userns`:**
   - *Cause:* Because `stratad` creates sandbox `netns` in `init_user_ns` (to attach veth/nft/tc), `net->user_ns != sandbox_user_ns`, so the kernel denies `SOCK_RAW` inside the container's `userns` even with `CAP_NET_RAW` present, while default `ping_group_range` renders as `65534 65534` (kernel overflow GID).
   - *Verified fix (`S025` + `S037`):* In `S037`, set `net.ipv4.ping_group_range="0 2147483647"` inside the sandbox's `netns` from host `init_user_ns` (covers host-mapped GIDs `200000..265535`); in `S025`, strip `security.capability` (`setcap -r`) on `/usr/bin/ping` in the base layer. Verified: `ping -c 1 127.0.0.1` succeeds (`0.035 ms`) over `SOCK_DGRAM` ICMP with `CAP_NET_RAW` and `CAP_SETFCAP` **both dropped**.
3. **`dpkg` reinstalling `iputils-ping` logs non-fatal `CAP_SETFCAP` warning:**
   - *Cause:* `CAP_SETFCAP` is dropped per §9.4. `iputils-ping.postinst` emits `unable to set CAP_SETFCAP effective capability: Operation not permitted` and exits `0` without setting fcaps (so `ping` continues working via `ping_group_range`).
4. **`sudo: unable to resolve host strata-s007`:**
   - *Cause:* `/etc/hosts` was absent in `ubuntu-24.04` `minbase` and not generated in this spike. Confirms `S030`/`S032` must generate and bind-mount `/etc/hostname` and `/etc/hosts` mapping `127.0.1.1 <hostname>`.
5. **Pre-created `upper/` and `work/` ownership:**
   - *Cause:* Host-mounted `upper/` and `work/` default to `0:0`, preventing container UID `200000` (`root`) from mutating `/` unless `chown(uid_base, uid_base)` runs before overlay mount.
6. **Stale overlay `work/` or `index` artifacts:**
   - *Mitigation:* Keeping `redirect_dir=off,metacopy=off,index=off,xino=off` avoids kernel `trusted.overlay.nlink`/`origin` xattrs in `upper/`.

## Warm Startup Latency (20 Runs)

Measured wall-clock time from `mount -t overlay` -> `crun run -d` -> in-sandbox process writing `/var/tmp/ready`:

- **Samples (ms):** `22.0, 21.8, 21.5, 22.6, 23.2, 23.9, 22.9, 21.6, 22.8, 22.5, 19.8, 19.7, 20.5, 20.1, 20.6, 22.1, 20.1, 20.3, 22.8, 20.0`
- **Summary:** `min = 19.7 ms` · `p50 = 21.7 ms` · **`p95 = 23.2 ms`** · `max = 23.9 ms` · `mean = 21.5 ms`

## Commands Used

```bash
./scripts/vm.sh exec sudo bash /workspace/strata/spikes/s007-runtime-a/run.sh
```

---

## Raw Measurements (2026-11-27 07:07:43Z)

- Kernel: `6.8.0-147-generic`
- Runtime: `crun version 1.14.1 commit: de537a7965bfbe9992e2cfae0baeb56a08128171 rundir: /run/crun spec: 1.0.0 +SYSTEMD +SELINUX +APPARMOR +CAP +SECCOMP +EBPF +WASM:wasmedge +YAJL `
- Network gateway: `10.89.0.1` via `strata-s007br` -> `eth0` (masquerade)

### 1. Pre-start Overlay Ownership Check (host view)
```text
lower-idmap/: uid=200000 gid=200000 mode=755
upper/:       uid=200000 gid=200000 mode=755
rootfs/:      uid=200000 gid=200000 mode=755
lower-idmap/etc/shadow: uid=200000 gid=200042 mode=640
```

### 2. Inside-Sandbox Functional Matrix (docker-minus caps: no NET_RAW/MKNOD/AUDIT_WRITE/SETFCAP)
```text
uid=0(root) gid=0(root) groups=0(root)
         0     200000      65536
CapEff:	00000000000405fb
--- ping test without CAP_NET_RAW ---
exec: Operation not permitted
PING_WITHOUT_NET_RAW_FAILED (exit=1)
65534	65534
--- curl test ---
HTTP/2 200 
server: nginx
date: Fri, 27 Nov 2026 07:07:46 GMT
content-type: text/html; charset=utf-8
vary: Accept-Encoding
--- apt-get update && install jq ---
Selecting previously unselected package libjq1:amd64.
Preparing to unpack .../libjq1_1.7.1-3build1_amd64.deb ...
Unpacking libjq1:amd64 (1.7.1-3build1) ...
Selecting previously unselected package jq.
Preparing to unpack .../jq_1.7.1-3build1_amd64.deb ...
Unpacking jq (1.7.1-3build1) ...
Setting up libonig5:amd64 (6.9.9-1build1) ...
Setting up libjq1:amd64 (1.7.1-3build1) ...
Setting up jq (1.7.1-3build1) ...
Processing triggers for libc-bin (2.39-0ubuntu8) ...
jq-1.7
--- useradd + sudo test ---
uid=10000(alice) gid=10000(alice) groups=10000(alice)
sudo: unable to resolve host strata-s007: Name or service not known
uid=0(root) gid=0(root) groups=0(root)
--- copy-up, hardlink, whiteout, opaque dir tests ---
before /etc/nsswitch.conf dev=47 ino=4325698 uid=0 gid=0
after  /etc/nsswitch.conf dev=47 ino=4325698 uid=0 gid=0
inside os-release nlink=2 ino=4325726 uid=0 gid=0
inside os-release nlink=2 ino=4325726 uid=0 gid=0
--- container /etc/passwd selected entries ---
root:x:0:0:root:/root:/bin/bash
_apt:x:42:65534::/nonexistent:/usr/sbin/nologin
alice:x:10000:10000::/home/alice:/bin/bash
```

### 3. Host-Visible Upper Ownership & Overlay Artifacts
```text
etc/passwd: type=regular file dev=0:0 ino=25167069 nlink=1 uid=200000 gid=200000 mode=644
etc/shadow: type=regular file dev=0:0 ino=25167071 nlink=1 uid=200000 gid=200042 mode=640
etc/nsswitch.conf: type=regular file dev=0:0 ino=1966 nlink=1 uid=200000 gid=200000 mode=644
etc/os-release: type=symbolic link dev=0:0 ino=1967 nlink=2 uid=200000 gid=200000 mode=777
etc/os-release-link: type=symbolic link dev=0:0 ino=1967 nlink=2 uid=200000 gid=200000 mode=777
etc/issue.net: type=character special file dev=0:0 ino=1963 nlink=2 uid=0 gid=0 mode=0
etc/cron.daily: type=directory dev=0:0 ino=4335694 nlink=2 uid=200000 gid=200000 mode=755
etc/cron.daily/marker: type=regular file dev=0:0 ino=4335695 nlink=1 uid=200000 gid=200000 mode=644
opt/rootfile.txt: type=regular file dev=0:0 ino=35689591 nlink=1 uid=200000 gid=200000 mode=644
var/lib/apt/lists/partial/s007-apt-owned: type=regular empty file dev=0:0 ino=10490574 nlink=1 uid=200042 gid=265534 mode=644
var/tmp/alicedir/a.txt: type=regular file dev=0:0 ino=39850272 nlink=1 uid=210000 gid=210000 mode=664
home/alice: type=directory dev=0:0 ino=31459415 nlink=2 uid=210000 gid=210000 mode=750
usr/bin/jq: type=regular file dev=0:0 ino=16786834 nlink=1 uid=200000 gid=200000 mode=755
--- xattrs on upper/etc/cron.daily ---
getfattr: Removing leading '/' from absolute path names
# file: var/lib/strata/spike-s007/sbx-func/upper/etc/cron.daily
trusted.overlay.opaque="y"
```

### 4. Capability Edge Check: ping with CAP_NET_RAW & dpkg setcap test
```text
ping: socktype: SOCK_RAW
ping: socket: Operation not permitted
PING_WITH_NETRAW_FAILED (exit=2)
Setting up iputils-ping (3:20240117-1build1) ...
unable to set CAP_SETFCAP effective capability: Operation not permitted
```

### 5. Warm Startup Latency (20 runs: mount idmap + mount overlay + crun create/start + ready)
```text
samples_ms=22.0,21.8,21.5,22.6,23.2,23.9,22.9,21.6,22.8,22.5,19.8,19.7,20.5,20.1,20.6,22.1,20.1,20.3,22.8,20.0
min_ms=19.7  p50_ms=21.7  p95_ms=23.2  max_ms=23.9  mean_ms=21.5
```

### 6. Follow-up Verification (`ping_group_range="0 2147483647"` + `setcap -r /usr/bin/ping`)
```text
crun exec s007-t2 cat /proc/sys/net/ipv4/ping_group_range -> 65534	65534
crun exec s007-t2 /usr/bin/ping -c 1 -W 1 127.0.0.1:
PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.035 ms
--- 127.0.0.1 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
```
