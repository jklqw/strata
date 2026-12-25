# Strata Security & Isolation Model (Phase S3)

Strata isolates untrusted multi-tenant workloads where each sandbox user may elevate to `root` inside their sandbox (`sudo`), while strictly protecting the host kernel, daemon (`stratad`), host filesystem, and co-located sandboxes.

## Defense-in-Depth Controls

| Layer | Enforcement Mechanism | Key Details |
|---|---|---|
| **User Namespace (`ADR-0003`)** | Dedicated non-overlapping `65,536`-ID host UID/GID slice (`>= 200000`) | Container UID `0` maps to `uid_base` (`>= 200000`), never host UID `0`. Lower layers use `X-mount.idmap`; `/home/<username>` owns host UID `uid_base + uid`. |
| **Capabilities (§9.4)** | Exact allowlist (`0x000405fb`), `Ambient: []`, `Inheritable: []` | Bounding/Permitted set: `CAP_{CHOWN,DAC_OVERRIDE,FSETID,FOWNER,KILL,SETGID,SETUID,SETPCAP,NET_BIND_SERVICE,SYS_CHROOT}` (`NET_RAW`, `MKNOD`, `AUDIT_WRITE`, `SETFCAP` dropped). Unprivileged `alice` runs with `CapEff = 0000000000000000`; `NoNewPrivileges = false` allows setuid `sudo` up to `CapBnd`. |
| **Seccomp (`deploy/seccomp.json`)** | Default `SCMP_ACT_ERRNO(EPERM)` + explicit allowlist | Denies `mount`, `umount2`, `unshare`, `setns`, `pivot_root`, `ptrace`, `process_vm_readv`, `init_module`, `finit_module`, `bpf`, `perf_event_open`, `keyctl`, `add_key`, `mknod`, `AF_PACKET`/`SOCK_RAW`. `clone3` returns `ENOSYS` (forcing glibc fallback to `clone`), and `clone` rejects any `CLONE_NEW*` namespace flag (`arg0 & 0x7e020000 != 0`). |
| **Filesystem & `/proc`/`/sys`** | Read-only + masked OCI paths, `openat2` Home API | Masks `/proc/{kcore,keys,timer_list,sched_debug,acpi,scsi}`, `/sys/firmware`; mounts `/proc/{bus,fs,irq,sys,sysrq-trigger}` read-only. Zero host bind mounts; PID namespace hides all host PIDs. |
| **Cgroups v2 & Rlimits** | `strata.slice/<id>.scope` + `RLIMIT_NOFILE=4096` + `RLIMIT_CORE=0` | Hard `memory.max` (`memory.swap.max=0`, `memory.oom.group=1`), `pids.max`, CPU `cpu.max` + burst, dual XFS `prjquota` (`upper+work` + `home`), and bounded `256 KiB` × 4 console log rotation. |
| **Networking (`ADR-0011`)** | Pure-L3 `/32` P2P veth + exclusive `table inet strata` + `tc` | Drops sandbox↔sandbox, sandbox→host (except `<gwIP>:53` DNS), L2 spoofing, RFC1918/metadata (`169.254.169.254`), non-IPv4, and SMTP ports (`25,465,587`). |
| **Control-Plane API (§13.2)** | Deny-by-default `SO_PEERCRED` (`0660` Unix socket) or mTLS + bearer TCP | Only root and configured `listen.unix_group` (`strata`) connect locally; TCP is disabled by default (`listen.tcp: ""`) and requires `tls.client_ca` or `bearer_token_file` with strict `1 MiB` JSON body caps and recursive secret redaction in logs/`exec_audit`. |
| **Host API Boundaries** | Descriptor-rooted `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` | Home API opens regular files with `O_NONBLOCK \| O_NOFOLLOW \| O_NOCTTY` + `fstat`, enforces atomic `.strata-tmp-*` `renameat2`, caps upload size/disk quota, and ignores query target overrides on port tunnels. See [`docs/home-api.md`](home-api.md), [`docs/runtime.md`](runtime.md), and [`docs/networking.md`](networking.md). |

> **Security bugs found and fixed during `S047` verification:**
> 1. `internal/oci/generator.go` previously populated `Ambient` capabilities equal to `DefaultCapabilities()`, causing `crun exec --user 10000:10000` to execute unprivileged sandbox users with `CapEff = 00000000000405fb`. Clearing `Ambient` and `Inheritable` drops unprivileged `CapEff` cleanly to `0x0` while keeping `sudo -n` working via `CapBnd`.
> 2. `deploy/seccomp.json` previously allowed unconditional `clone` and `clone3`. Blocking `clone3` (`ENOSYS`) and `clone` namespace creation flags (`0x7e020000`) prevents nested `CLONE_NEWUSER`/`CLONE_NEWNS`/`CLONE_NEWNET` creation inside both container `root` and unprivileged `alice`.

---

## Security Escape & Isolation Test Matrix (`S047` & `S046`)

All runtime checks below were executed on Ubuntu 24.04 (`strata-dev`, kernel `6.8.0-151-generic`, `crun 1.14.1`, XFS `prjquota`) inside `TestS047ContainerEscapeAndIsolationVM` (plus network L3/host isolation in `TestS046LifecycleAptPersistenceLimitsIsolationHomeAndKill9VM`). Every exec/terminal attempt was also verified recorded in SQLite `exec_audit` (`>= 28` rows without storing env vars or raw args).

| Attempt | Expected Outcome | Test Name | Result |
|---|---|---|---|
| `mount("tmpfs", "/tmp", ...)` & `umount2("/", MNT_DETACH)` (`root` & `alice`) | Denied (`EPERM` via seccomp / `CAP_SYS_ADMIN` absent) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/mount_umount` | **PASS** |
| `unshare(CLONE_NEWUSER/NEWNET)`, `setns(/proc/1/ns/mnt)`, `nsenter --target 1` (`root` & `alice`) | Denied (`EPERM` / `ENOENT`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/unshare_nsenter_setns` | **PASS** |
| Nested userns creation (`unshare --user`, `SYS_clone3(CLONE_NEWUSER)`, `SYS_clone(CLONE_NEWUSER)`) (`root` & `alice`) | Denied (`ENOSYS` on `clone3`, `EPERM` on `clone`/`unshare`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/nested_userns` | **PASS** |
| `ptrace(PTRACE_ATTACH)` on host `stratad` PID & container PID 1 + `process_vm_readv` (`root` & `alice`) | Denied (`EPERM` / `ESRCH`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/ptrace_foreign_processes` | **PASS** |
| Host PID visibility via `/proc/<hostPID>` or `/proc/[0-9]*/comm` (`root` & `alice`) | Host processes invisible in container PID namespace | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/proc_host_pids_invisible` | **PASS** |
| Writes to `/proc/sysrq-trigger`, `/proc/sys/kernel/{hostname,core_pattern}`, `/sys/kernel/uevent_helper`, `/sys/power/state` (`root` & `alice`) | Denied (`EROFS` / `EACCES`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/proc_sysrq_and_sysfs_writes` | **PASS** |
| `mknod` char/block nodes & opening `/dev/{mem,kmem,kmsg,sda,vda,loop0}` (`root` & `alice`) | Denied (`EPERM` / `ENOENT` / `EACCES`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/mknod_and_device_access` | **PASS** |
| Kernel module loading (`init_module`, `finit_module`) (`root` & `alice`) | Denied (`EPERM`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/module_loading` | **PASS** |
| Raw & packet sockets (`AF_PACKET`, `AF_INET` + `SOCK_RAW`) (`root` & `alice`) | Denied (`EPERM`, `CAP_NET_RAW` dropped) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/raw_and_packet_sockets` | **PASS** |
| Kernel tracing/keyring syscalls (`bpf`, `perf_event_open`, `keyctl`, `add_key`) (`root` & `alice`) | Denied (`EPERM`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/bpf_perf_keyctl` | **PASS** |
| Cgroup v2 escape writes (`/sys/fs/cgroup/{cgroup.procs,memory.max,../memory.max,release_agent,notify_on_release}`) (`root` & `alice`) | Denied (`EROFS` / `EACCES`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/cgroup_escape_writes` | **PASS** |
| `/proc/self/exe` & `/proc/1/exe` writable open (`CVE-2019-5736` class) (`root` & `alice`) | Denied (`EACCES` / `ETXTBSY`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/proc_self_exe_overwrite` | **PASS** |
| `pivot_root` & `fd`-held `chroot("..")` escape toward host sentinel (`root` & `alice`) | `pivot_root` denied; host sentinel unreachable (`ENOENT`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/chroot_pivot_root_tricks` | **PASS** |
| Reading `/proc/kcore` & writing `/proc/{bus,fs,irq,sys,sysrq-trigger}`, `/sys/firmware` (`root` & `alice`) | Masked (null bytes) and read-only (`EROFS`/`EACCES`) | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/readonly_and_masked_paths` | **PASS** |
| Effective state audit (`CapBnd`, `CapEff`, `Seccomp=2`, `NoNewPrivs=0`, `uid_map`, `mountinfo` col-5, host sentinel, `sudo -n`) (`root` & `alice`) | Exact §9.4 masks (`CapEff=000405fb` root, `0` alice), unprivileged host UIDs (`>=200000`), allowlisted mounts only | `TestS047ContainerEscapeAndIsolationVM/{root,alice}/effective_security_state` | **PASS** |
| Home API path traversal (`../..` & `%2e%2e`) | HTTP `400`/`403`/`404` | `TestS047ContainerEscapeAndIsolationVM/home_api_negative_security` | **PASS** |
| Home API symlink escape (`/etc/passwd`, host dir) & hostile FIFO (`mkfifo`) | Symlink rejected; FIFO returns `415 unsupported_file_type` without blocking `stratad`; safely flagged in `GET /home/tree` | `TestS047ContainerEscapeAndIsolationVM/home_api_negative_security` | **PASS** |
| Hostile live directory/symlink swap race against Home API `GET` & `PUT` | `openat2(RESOLVE_BENEATH \| RESOLVE_NO_SYMLINKS)` prevents `/etc/passwd` leak | `TestS047ContainerEscapeAndIsolationVM/home_api_negative_security` | **PASS** |
| Hardlink overwrite protection via Home API `PUT` | Atomic `.strata-tmp-*` + `renameat2` replaces link without mutating `orig.txt` | `TestS047ContainerEscapeAndIsolationVM/home_api_negative_security` | **PASS** |
| Oversized upload (`140 MiB > 128 MiB` quota/cap) & mid-stream aborted upload | HTTP `413`/`507` / `500` error, zero leaked targets or staging files | `TestS047ContainerEscapeAndIsolationVM/home_api_negative_security` | **PASS** |
| Fork bomb (`200` forks against `pids.max=48`) & FD exhaustion (`10000` opens vs `RLIMIT_NOFILE=4096`) | Fork fails (`EAGAIN`); `open` stops at `EMFILE` | `TestS047ContainerEscapeAndIsolationVM/resource_exhaustion` | **PASS** |
| Disk fill (`200 MiB` vs `disk_mb=128`) & inode exhaustion (`40000` files vs `32768` cap) | Both fail cleanly with `ENOSPC` under XFS `prjquota` | `TestS047ContainerEscapeAndIsolationVM/resource_exhaustion` | **PASS** |
| PID 1 console log flood (`1.5 MiB`) & memory exhaustion (`512 MiB` vs `memory_mb=256`) | Log archive capped/rotated `<= 1 MiB`; cgroup OOM kills sandbox while `stratad` `/readyz` + host RAM stay healthy and sandbox restarts cleanly | `TestS047ContainerEscapeAndIsolationVM/resource_exhaustion` | **PASS** |
| Post-suite host cleanliness (`strata doctor` + leak detector) | Zero `StatusFail` checks; zero leaked mounts, netns, veths, nft/tc rules, cgroups, or stray files | `TestS047ContainerEscapeAndIsolationVM` + `testharness.Require` | **PASS** |
| Sandbox↔sandbox L3/ARP/broadcast, host `0.0.0.0`, `stratad` socket, metadata `169.254.169.254`, SMTP `25/465/587`, port-tunnel target override | All dropped/blocked while sandbox DNS + internet egress succeed | `TestS046LifecycleAptPersistenceLimitsIsolationHomeAndKill9VM`, `TestPortsDiscoveryAndTunnelVM` | **PASS** |

---

## Known Limits (Not Covered in v0.1)

1. **Shared-kernel attack surface:** Under the default `crun` + user namespace driver (ADR-0001), all sandboxes share the host Linux kernel syscall and filesystem implementation (`overlayfs`, `xfs`, network stack). Kernel privilege-escalation vulnerabilities ("0-days") affecting allowed syscalls or namespace subsystems are **out of threat model** unless an operator selects gVisor (`runsc`), which interposes user-space syscall emulation at the cost of documented `sudo`/`ping` parity trade-offs (ADR-0001).
2. **Hardware and microarchitectural side channels:** Cache-timing, speculative-execution (Spectre/Meltdown/MDS variants), LLC contention, and Rowhammer attacks across co-located sandboxes on shared CPU cores are not mitigated by Strata; operators requiring hardware side-channel isolation should disable SMT/deploy microcode updates or dedicate hosts.
3. **Plaintext on host disk while sandboxes are running or warm:** Running and warm-stopped sandbox filesystems (`<data_dir>/sandboxes/<id>/{upper,work,home,rootfs}`) reside as plaintext directories on `STRATA_DATA_DIR`. Encrypted-at-rest checkpoints and blob storage arrive in Phase S4 (`S049`–`S066`); operators MUST place `STRATA_DATA_DIR` on `dm-crypt`/LUKS or `fscrypt` host storage (`strata doctor` checks and warns if unencrypted).
4. **`NoNewPrivileges = false` for `sudo` parity & `setuid/setgid/sticky` policy:** Per §9.4, containers set `noNewPrivileges: false` so unprivileged sandbox users can elevate via setuid `sudo`. Risk is bounded by `userns` (`uid_base >= 200000`, `size = userns.pool.size >= 65536`), `CapBnd = 0x000405fb`, seccomp filtering, masked `/proc`/`/sys`, and zero host mounts. Across checkpoint/restore/clone/diff, `0o7000` (`setuid`/`setgid`/`sticky`) mode bits are preserved ONLY for entries with validated in-namespace IDs (`uid, gid < userns_size`); manifest decode, restore (checked `uint64` `MapHostIDs` arithmetic rejecting `uint32` wrap-around and `(uid_t)-1`), clone, and diff reject any out-of-range ID, while the live scanner emits a `checkpoint.anomaly` event and skips it.
5. **Phase S4 cryptographic, GC & webhook controls (completed in `S049`–`S066`):**
   - **Confidentiality & integrity ([`docs/encryption.md`](encryption.md)):** All checkpoint chunks and manifests use `STRB v2` AEAD (`XChaCha20-Poly1305` / `AES-256-GCM` with `2^32` per-key invocation cap), length-prefixed AAD binding `(owner_id, chunk_id, magic, version, cipher_id, key_id)`, `HMAC-SHA256(k_id, plaintext)` chunk IDs isolated per owner, historical `key_version` lookup via `keys.ResolveKeyByID`, independent Python vector verification (`scripts/verify-crypto-vectors.py`), strictly scoped `.gitleaks.toml` (`scripts/verify-gitleaks.sh`), zero key leakage across logs/errors/JSON/panics, and monotonic `manifest_watermarks` rollback/fork enforcement.
   - **Data safety ([`docs/gc.md`](gc.md), [`docs/eviction.md`](eviction.md)):** Two-pass tombstone GC never auto-deletes `unknown_blobs` without explicit `--purge-unknown --force` + 7-day observation age + audit; eviction holds `FSWriterLocks` exclusively and re-verifies trashed trees against checkpoint file-index anchors before transitioning `cold`.
   - **Webhook SSRF hygiene ([`docs/hearth-contract.md`](hearth-contract.md)):** `hooks.allow_cidrs` / `hooks.allow_hosts` validate against link-local, metadata, multicast, `0.0.0.0/8`, unspecified/discard IPv6, bridge CIDRs, non-canonical IP literals, and overly broad masks at both startup and config reload, alongside single-step DNS resolution + `net.Dialer.Control` connect checks and no-redirect / no-secret-leak guards (`S060`, `F7`).

---

## Threat-Model Traceability Matrix (`S082` — `AGENTS.md` §13.1 & §13.2)

| §13.2 Control / §13.1 Threat | Implementation File(s) | Automated Test(s) | Status |
|---|---|---|---|
| **1. API auth, rate limits, size caps** | `internal/api/auth.go`, `internal/api/ratelimit.go`, `internal/api/server.go` | `TestRateLimiterBudgetsAndBoundedEviction`, `TestAPIHardeningVersioningSizeCapsRateLimitAndAudit`, `TestActorKeyNeverLeaksRawBearerSecret` | **VERIFIED** |
| **2. Isolation** (userns, seccomp, caps, masked `/proc`/`/sys`) | `internal/oci/generator.go`, `deploy/seccomp.json`, `internal/userns/` | `TestS047ContainerEscapeAndIsolationVM` | **VERIFIED** |
| **3. Filesystem** (`openat2`/`os.Root` jail, no symlinks, no `..`) | `internal/home/`, `internal/stats/`, `internal/cache/` | `TestS047ContainerEscapeAndIsolationVM/home_api_negative_security` | **VERIFIED** |
| **4. Network** (L3 `/32` veth, `inet strata`, SMTP/metadata block) | `internal/net/`, `internal/nft/` | `TestS046LifecycleAptPersistenceLimitsIsolationHomeAndKill9VM`, `TestPortsDiscoveryAndTunnelVM` | **VERIFIED** |
| **5. Resource limits** (mem/swap=0/cpu/pids/disk/nofile/log cap) | `internal/cgroup/`, `internal/quota/`, `internal/sched/`, `internal/logs/` | `TestOpsSuiteAnd50SandboxChurnSoakVM/{live_limits,oom,admission}` | **VERIFIED** |
| **6. Crypto** (`STRB v2`, AEAD, AAD, per-owner HKDF, rollback watermark) | `internal/crypto/`, `internal/keys/`, `internal/manifest/`, `internal/restore/` | `internal/crypto/*_test.go`, `scripts/verify-crypto-vectors.py` | **VERIFIED** |
| **7. Hooks & tunnel SSRF** (dial-time IP check, HMAC + 5-min skew) | `internal/hooks/`, `internal/ports/` | `internal/hooks/*_test.go`, `TestPortsDiscoveryAndTunnelVM` | **VERIFIED** |
| **8. Abuse detection & auto-throttle** | `internal/abuse/`, `cmd/stratad/main.go` | `internal/abuse/*_test.go`, `TestOpsSuiteAnd50SandboxChurnSoakVM/abuse_cpu_burner` | **VERIFIED** |
| **9. Audit log & secret redaction** | `internal/api/audit.go`, `internal/logs/`, `cmd/stratad/main.go` | `TestAPIHardeningVersioningSizeCapsRateLimitAndAudit`, `TestUpdateUsesLiveLimitsApplierAuditAndRollback` | **VERIFIED** |
| **10. Daemon hardening & crash-safe reconcile** | `deploy/stratad.service`, `deploy/strata-daemon.slice`, `internal/host/host.go`, `internal/runtime/controller.go` | `TestEvalDaemonProtection`, `systemd-analyze verify`, `TestOpsSuiteAnd50SandboxChurnSoakVM` (0 leaks) | **VERIFIED** |
| **11. Supply chain** (pinned toolchains, SBOM, `govulncheck`, `gitleaks`) | `.gitleaks.toml`, `scripts/verify-gitleaks.sh`, `Makefile` | `make vuln secrets` (0 vulns in code, 0 leaks + negative planted-key check) | **VERIFIED** |

### Findings Fixed in `S082`
1. **`internal/api/auth.go`:** Remote TCP-TLS bearer token comparison now hashes both candidate and expected tokens with SHA-256 before `subtle.ConstantTimeCompare` to eliminate length-mismatch timing leakage.
2. **`internal/api/ratelimit.go`:** `ActorKey(r)` now explicitly normalizes `tcp-tls` identities so bearer-authenticated TCP callers cannot leak raw token values into rate-limit keys or audit entries (`TestActorKeyNeverLeaksRawBearerSecret`).
3. **`internal/ops/ops_integration_test.go`:** Added live VM `abuse_cpu_burner` test proving a real CPU burner triggers `abuse.suspect` and auto-throttles `cpu.max` to `200m` while a benign sandbox triggers zero events.
