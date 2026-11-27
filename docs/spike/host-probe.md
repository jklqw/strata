# Host Capability Probe Baseline (`S005`)

> **Date:** 2026-11-27
> **Producer:** [`scripts/probe-host.sh`](../../scripts/probe-host.sh)
> **Targets probed:**
> 1. **Target Linux environment (`strata-dev` VM):** Ubuntu 24.04.5 LTS (`noble`), kernel `6.8.0-147-generic` (run as `root`).
> 2. **Workstation host (`fedora`):** Fedora Linux 43, kernel `7.2.11-100.fc43.x86_64` (run unprivileged).

## Summary Matrix

| Capability | Target Requirement | Ubuntu 24.04.5 VM (`6.8.0-147`) | Fedora 43 Host (`7.2.11`) | Notes |
|---|---|---|---|---|
| Kernel | `>= 6.1` | `6.8.0-147-generic` (PASS) | `7.2.11-100.fc43.x86_64` (PASS) | Both exceed minimum |
| OverlayFS | `redirect_dir=off,metacopy=off,index=off,xino=off` | PASS (live mount + whiteout `0/0` tested) | `overlay` module present (root mount skipped) | Clean upper whiteouts verified |
| User namespaces | 65 536-ID range per sandbox | PASS via root `uid_map`/`gid_map` (`0 -> 200000:65536`) | `max_user_namespaces=70939`, unpriv `unshare` OK | Ubuntu 24.04 sets `apparmor_restrict_unprivileged_userns=1` |
| Idmapped mounts + overlay | Kernel `>= 5.19` | PASS (`X-mount.idmap=0:200000:65536` as overlay `lowerdir`) | `util-linux 2.41.5` (`idmapping`) | Eliminates copying/chowning base layers |
| Cgroup v2 | `cgroup2fs` + `memory cpu io pids cpuset` | PASS (all 5 controllers + `cgroup.freeze`, `cpu.max.burst`, `memory.events`, `memory.oom.group`, `memory.swap.max`) | `cgroup2fs` + all 5 controllers present | Ready for S035/S067 |
| Disk quota | XFS `prjquota` at `/var/lib/strata` | PASS (`/dev/loop0` XFS `prjquota` accounting & enforcement `ON`) | Host root is `btrfs` (`xfs_quota` installed) | Loopback XFS works cleanly in VM |
| Encryption-at-rest | `dm-crypt`/`LUKS` or `fscrypt` | `cryptsetup` present; VM disk is unencrypted (host is LUKS-backed) | Root sits on `dm-crypt` (`luks-...`) | `strata doctor` should warn on unencrypted `STRATA_DATA_DIR` |
| Networking | `nftables`, `iproute2`, `tc`, `ip_forward` | `nft v1.0.9` table test PASS; `tc` present; `ip_forward=0` | `nft v1.1.3`, `tc` present; `ip_forward=0` | `stratad` must enable `net.ipv4.ip_forward=1` |
| Runtimes & image tools | `crun`, `runc`, `runsc`, `mmdebstrap`, `go` | `crun 1.14.1`, `runc 1.3.4`, `runsc 20261123.1`, `mmdebstrap 1.4.3`, `go1.27.4` | `crun 1.28`, `runc 1.5.2`, `go1.27.4` (`runsc`/`mmdebstrap` absent) | All 3 runtimes ready in VM for S007/S008 |

## Key Findings for Phase S0 Spikes

1. **Direct `/proc/<pid>/uid_map` vs `newuidmap`:** As `root`, `unshare --map-users=...` delegates to `newuidmap` and fails unless `/etc/subuid` authorizes `root`; writing `/proc/<pid>/{setgroups,uid_map,gid_map}` directly (as `stratad`/OCI runtime does) succeeds immediately for `0 -> 200000:65536`.
2. **Ubuntu 24.04 AppArmor userns restriction:** `kernel.apparmor_restrict_unprivileged_userns = 1` blocks unprivileged `unshare --user` by default (`nobody` gets `EPERM`), which strengthens defense-in-depth inside sandboxes while `stratad` (root) and OCI runtimes can create user namespaces.
3. **Idmapped overlay lowerdir verified:** `mount --bind -o X-mount.idmap=0:200000:65536` works as an `overlay` `lowerdir` on Ubuntu 24.04 (`6.8.0-147-generic`), confirming Hypothesis A/ADR-0003 candidate #1 is viable on the target kernel.
4. **IP forwarding disabled by default:** `net.ipv4.ip_forward` defaults to `0`; `stratad` must set or verify `net.ipv4.ip_forward = 1` when initializing `strata0`.

## Commands Used

```bash
# Inside Ubuntu 24.04 dev VM (root)
./scripts/vm.sh exec sudo ./scripts/probe-host.sh /var/lib/strata

# On Fedora 43 workstation host (unprivileged)
./scripts/probe-host.sh /var/lib/strata
```

---

## Host Probe: lima-strata-dev (2026-11-27 01:44:45Z)

- **Run as:** `uid=0(root) gid=0(root) groups=0(root)`
- **Data dir probed:** `/var/lib/strata`

### 1. System & Kernel

```text
Linux lima-strata-dev 6.8.0-147-generic #147-Ubuntu SMP PREEMPT_DYNAMIC Thu Sep 24 11:33:16 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux
PRETTY_NAME="Ubuntu 24.04.5 LTS"
NAME="Ubuntu"
VERSION="24.04.5 LTS (Noble Numbat)"
CPUs: 2
               total        used        free      shared  buff/cache   available
Mem:            3911         425        2951           1         762        3485
Swap:              0           0           0
LSMs: lockdown,capability,landlock,yama,apparmor
systemd 255 (255.4-1ubuntu8.18)
+PAM +AUDIT +SELINUX +APPARMOR +IMA +SMACK +SECCOMP +GCRYPT -GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN +IPTC +KMOD +LIBCRYPTSETUP +LIBFDISK +PCRE2 -PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD -BPF_FRAMEWORK -XKBCOMMON +UTMP +SYSVINIT default-hierarchy=unified
```

### 2. OverlayFS

```text
grep overlay /proc/filesystems:
nodev	overlay
overlay module parameters:
  check_copy_up=N
  index=N
  metacopy=N
  nfs_export=N
  redirect_always_follow=Y
  redirect_dir=N
  redirect_max=256
  xino_auto=Y
overlay mount (redirect_dir=off,metacopy=off,index=off,xino=off): OK
total 8
drwxr-xr-x 2 root root 4096 Nov 27 05:14 .
drwxr-xr-x 6 root root 4096 Nov 27 05:14 ..
c--------- 2 root root 0, 0 Nov 27 05:14 base.txt
-rw-r--r-- 1 root root    0 Nov 27 05:14 upper.txt
```

### 3. User Namespaces & SubIDs

```text
/proc/sys/user/max_user_namespaces = 15327
/proc/sys/kernel/unprivileged_userns_clone = 1
/proc/sys/kernel/apparmor_restrict_unprivileged_userns = 1
/etc/subuid:
vbnm:100000:65536
/etc/subgid:
vbnm:100000:65536
unshare --user --map-root-user id: uid=0(root) gid=0(root) groups=0(root)
unprivileged nobody unshare --user --map-root-user: unshare: write failed /proc/self/uid_map: Operation not permitted
root direct uid_map/gid_map (0..65535 -> 200000..265535): OK (0     200000      65536)
```

### 4. Idmapped Mounts (Kernel >= 5.19 + OverlayFS Lower)

```text
mount from util-linux 2.39.3 (libmount 2.39.3: selinux, smack, btrfs, verity, namespaces, idmapping, statx, assert, debug)
idmapped bind file uid=200000 gid=200000
overlay over idmapped lower uid=200000 gid=200000
overlay over idmapped lowerdir: OK
```

### 5. Cgroup v2 & Controllers

```text
cgroup fstype: cgroup2fs
root controllers: cpuset cpu io memory hugetlb pids rdma misc
root subtree_control: cpuset cpu io memory pids
probe dir files:
cgroup.freeze
cpu.max
cpu.max.burst
cpu.weight
io.max
memory.events
memory.high
memory.max
memory.oom.group
memory.swap.max
pids.max
```

### 6. Filesystems, Disk Quota & Encryption-at-Rest

```text
Filesystem     Type  Size  Used Avail Use% Mounted on
/dev/vda1      ext4  8.7G  2.9G  5.8G  34% /
/dev/loop0     xfs   4.0G  110M  3.9G   3% /var/lib/strata
findmnt /var/lib/strata:
/var/lib/strata /dev/loop0 xfs    rw,relatime,attr2,inode64,logbufs=8,logbsize=32k,prjquota
xfs_quota version 6.6.0
User quota state on /var/lib/strata (/dev/loop0)
  Accounting: OFF
  Enforcement: OFF
  Inode: N/A
Blocks grace time: [--------]
Blocks max warnings: 0
Inodes grace time: [--------]
Inodes max warnings: 0
Realtime Blocks grace time: [--------]
Group quota state on /var/lib/strata (/dev/loop0)
  Accounting: OFF
  Enforcement: OFF
  Inode: N/A
Blocks grace time: [--------]
Blocks max warnings: 0
Inodes grace time: [--------]
Inodes max warnings: 0
Realtime Blocks grace time: [--------]
Project quota state on /var/lib/strata (/dev/loop0)
  Accounting: ON
  Enforcement: ON
  Inode: #131 (1 blocks, 1 extents)
Blocks grace time: [7 days]
Blocks max warnings: 0
Inodes grace time: [7 days]
Inodes max warnings: 0
Realtime Blocks grace time: [7 days]
quota: /usr/bin/quota
repquota: /usr/sbin/repquota
tune2fs: /usr/sbin/tune2fs
cryptsetup: /usr/sbin/cryptsetup
fscrypt: missing
dmsetup: /usr/sbin/dmsetup
```

### 7. Networking, nftables & Traffic Control

```text
nftables v1.0.9 (Old Doc Yak #3)
ip utility, iproute2-6.1.0, libbpf 1.3.0
tc utility, iproute2-6.1.0, libbpf 1.3.0
net.ipv4.ip_forward = 0
nftables table create/delete: OK
```

### 8. Runtimes & Build Tools

```text
--- crun (/usr/bin/crun) ---
crun version 1.14.1
commit: de537a7965bfbe9992e2cfae0baeb56a08128171
rundir: /run/crun
spec: 1.0.0
+SYSTEMD +SELINUX +APPARMOR +CAP +SECCOMP +EBPF +WASM:wasmedge +YAJL
--- runc (/usr/sbin/runc) ---
runc version 1.3.4-0ubuntu1~24.04.1
spec: 1.2.1
go: go1.24.4
libseccomp: 2.5.5
--- runsc (/usr/bin/runsc) ---
runsc version release-20261123.1
spec: 1.2.1
--- mmdebstrap (/usr/bin/mmdebstrap) ---
mmdebstrap 1.4.3
--- debootstrap (/usr/sbin/debootstrap) ---
debootstrap 1.0.134ubuntu2
--- go (/usr/local/bin/go) ---
go version go1.27.4 linux/amd64
--- sqlite3 (/usr/bin/sqlite3) ---
3.45.1 2024-01-30 16:01:20 e876e51a0ed5c5b3126f52e532044363a014bc594cfefa87ffb5b82257ccalt1 (64-bit)
--- zstd (/usr/bin/zstd) ---
*** Zstandard CLI (64-bit) v1.5.5, by Yann Collet ***
NoNewPrivs:	0
Seccomp:	0
```

---

## Host Probe: fedora (2026-11-27 01:44:47Z)

- **Run as:** `uid=1000(vbnm) gid=1000(vbnm) groups=1000(vbnm),10(wheel),967(toranon),1001(fuse) context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023`
- **Data dir probed:** `/var/lib/strata`

### 1. System & Kernel

```text
Linux fedora 7.2.11-100.fc43.x86_64 #1 SMP PREEMPT_DYNAMIC Thu Oct 15 15:54:46 UTC 2026 x86_64 GNU/Linux
NAME="Fedora Linux"
VERSION="43 (Workstation Edition)"
PRETTY_NAME="Fedora Linux 43 (Workstation Edition)"
CPUs: 12
               total        used        free      shared  buff/cache   available
Mem:           17812        9983         757          68        6959        7829
Swap:           8191           3        8188
LSMs: lockdown,capability,yama,selinux,bpf,landlock,ipe,ima,evm
systemd 258 (258.11-1.fc43)
+PAM +AUDIT +SELINUX -APPARMOR +IMA +IPE +SMACK +SECCOMP -GCRYPT +GNUTLS +OPENSSL +ACL +BLKID +CURL +ELFUTILS +FIDO2 +IDN2 -IDN -IPTC +KMOD +LIBCRYPTSETUP +LIBCRYPTSETUP_PLUGINS +LIBFDISK +PCRE2 +PWQUALITY +P11KIT +QRENCODE +TPM2 +BZIP2 +LZ4 +XZ +ZLIB +ZSTD +BPF_FRAMEWORK +BTF +XKBCOMMON +UTMP +SYSVINIT +LIBARCHIVE
```

### 2. OverlayFS

```text
grep overlay /proc/filesystems:
nodev	overlay
overlay module parameters:
  check_copy_up=N
  index=N
  metacopy=N
  nfs_export=N
  redirect_always_follow=Y
  redirect_dir=N
  redirect_max=256
  xino_auto=N
overlay live mount probe: SKIPPED (requires root)
```

### 3. User Namespaces & SubIDs

```text
/proc/sys/user/max_user_namespaces = 70939
/etc/subuid:
vbnm:524288:65536
/etc/subgid:
vbnm:524288:65536
unshare --user --map-root-user id: uid=0(root) gid=0(root) groups=0(root),65534(nobody) context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023
```

### 4. Idmapped Mounts (Kernel >= 5.19 + OverlayFS Lower)

```text
mount from util-linux 2.41.5 (libmount 2.41.5: selinux, btrfs, namespaces, idmapping, fd-based-mount, statmount, statx, assert, debug)
idmapped mount probe: SKIPPED (requires root)
```

### 5. Cgroup v2 & Controllers

```text
cgroup fstype: cgroup2fs
root controllers: cpuset cpu io memory hugetlb pids rdma misc dmem
root subtree_control: cpu io memory pids
cgroup controller file probe: SKIPPED (requires root + cgroup2fs)
```

### 6. Filesystems, Disk Quota & Encryption-at-Rest

```text
Filesystem                                            Type   Size  Used Avail Use% Mounted on
/dev/mapper/luks-0c7f94c3-92c3-48b8-a5c6-95e36526f682 btrfs  308G  298G  8.9G  98% /
Filesystem                                            Type   Size  Used Avail Use% Mounted on
/dev/mapper/luks-0c7f94c3-92c3-48b8-a5c6-95e36526f682 btrfs  308G  298G  8.9G  98% /
findmnt /var/lib/strata:
(/var/lib/strata not a separate mountpoint)
xfs_quota version 6.15.0
quota: /usr/bin/quota
repquota: /usr/bin/repquota
tune2fs: /usr/bin/tune2fs
cryptsetup: /usr/bin/cryptsetup
fscrypt: missing
dmsetup: /usr/bin/dmsetup
```

### 7. Networking, nftables & Traffic Control

```text
nftables v1.1.3 (Commodore Bullmoose #4)
ip utility, iproute2-6.14.0, libbpf 1.6.1
tc utility, iproute2-6.14.0, libbpf 1.6.1
net.ipv4.ip_forward = 0
nftables live probe: SKIPPED (requires root)
```

### 8. Runtimes & Build Tools

```text
--- crun (/usr/bin/crun) ---
crun version 1.28
commit: 54f16ffbefcd022bf032af768b5c5ce075c18bfc
rundir: /run/user/1000/crun
spec: 1.0.0
+SYSTEMD +SELINUX +APPARMOR +CAP +SECCOMP +EBPF +CRIU +LIBKRUN +WASM:wasmedge +JSON_C
--- runc (/usr/bin/runc) ---
runc version 1.5.2
commit: v1.5.2-0-g29dd3dc2
spec: 1.3.0
go: go1.27.3
libseccomp: 2.6.1
--- runsc: NOT INSTALLED ---
--- mmdebstrap: NOT INSTALLED ---
--- debootstrap: NOT INSTALLED ---
--- go (/home/vbnm/.local/bin/go) ---
go version go1.27.4 linux/amd64
--- sqlite3: NOT INSTALLED ---
--- zstd (/usr/bin/zstd) ---
*** Zstandard CLI (64-bit) v1.5.7, by Yann Collet ***
NoNewPrivs:	0
Seccomp:	0
```
