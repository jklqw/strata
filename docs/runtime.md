# Sandbox Runtime

Strata runs isolated Ubuntu sandboxes from shared read-only layers using direct OCI bundles (`crun` default per [ADR-0001](adr/0001-oci-runtime.md)), idmapped OverlayFS mounts ([ADR-0003](adr/0003-overlay-userns-uid-mapping.md)), per-sandbox cgroups v2, pure-L3 networking ([`docs/networking.md`](networking.md)), daemon-mediated Home access ([`docs/home-api.md`](home-api.md)), and defense-in-depth hardening ([`docs/security.md`](security.md)).

## Architecture Overview: Drivers, Rootfs, PID 1 & Lifecycle

- **OCI Drivers (`internal/runtime`):** Drives `crun` (primary), `runc` (compatible), or `runsc` (`--overlay2=none` + `--detach`, gVisor trade-offs documented in ADR-0001) directly via argument vectors — **never invoking a shell**.
- **Shared Rootfs & User Namespaces (`internal/overlay`, `internal/userns`, `internal/oci`):**
  - Each sandbox receives a disjoint `65,536`-ID host UID/GID slice (`>= 200000`) persisted in SQLite (`subid_allocations`) and released only on hard purge.
  - Lower image/toolchain layers (`<= 10`, total mount options `<= 4095` bytes) are bind-mounted with kernel `X-mount.idmap=0:<uid_base>:65536` and stacked over `upper/` and `work/` with `redirect_dir=off,metacopy=off,index=off,xino=off`.
  - `/home/<username>` (`uid_base + uid`) and generated `/etc/{hostname,hosts,resolv.conf}` (`uid_base:uid_base`) are bind-mounted outside `upper/`. `/tmp` (`min(25% memory, 512 MiB)`, `nosuid,nodev`) and `/dev/shm` are bounded tmpfs mounts.
- **PID 1 Supervisor (`cmd/strata-init`):** Static `CGO_ENABLED=0` binary inside the base image validating CLI flags (never trusting container env), provisioning `/etc/{group,passwd,shadow}` and `visudo -cf -`-verified `0440` sudoers atomically via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, setting top-level `/home/<username>` ownership, reaping zombies (`wait4`), forwarding shutdown signals with grace timeout, and emitting `strata-init: ready` + PID-bound `.strata-init-ready`.
- **Lifecycle, Cgroups v2 & Crash Recovery (`internal/cgroup`, `internal/runtime/controller.go`):**
  - Enforces strict §11.1 transitions (`created`, `starting`, `running`, `pausing`, `paused`, `stopping`, `stopped`, `deleting`, `deleted`) via atomic SQLite CAS (`TransitionState`).
  - Places each sandbox in `/sys/fs/cgroup/strata.slice/<id>.scope` (`memory.max`, 90% `memory.high`, `memory.swap.max=0`, `memory.oom.group=1`, clamped `cpu.max.burst` + `cpu.max`, `pids.max`, `cgroup.freeze`, `inotify` `memory.events` `sandbox.oom`), while protecting `stratad` in `strata-daemon.slice`.
  - Synchronous startup and periodic `Controller.Reconcile` preserve running containers across `kill -9 stratad`, mark exited ones `sandbox.crashed`, unwind half-transitioned states, and sweep orphan containers/scopes/mounts/veths without touching foreign host resources.

## OCI Runtime Root & State Layout

- **Bundle dir:** `<data_dir>/sandboxes/<id>/bundle/config.json` (generated via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`).
- **Runtime state root:** `<data_dir>/runtime/<driver>/<id>/` (`--root`). `crun create` copies the bundle spec into `<rt_root>/<id>/config.json` alongside `<rt_root>/<id>/status` and `<rt_root>/<id>/seccomp.bpf`.

## `crun exec: error loading config.json` Flake (**MITIGATED**)

**Observed symptom:** On the first run of `scripts/demo-s3b.sh` immediately after a cold VM boot, `crun --root <rt_root> exec <id> ...` exited with `error loading config.json` right after sandbox startup. Subsequent runs and `N=50` post-transition exec stress tests (`TestExecStressImmediatelyAfterLifecycleTransitionsVM`) passed cleanly without reproducing the original cold-boot failure.

**Status & what is proven vs. not proven:**
1. **Proven:** `crun 1.14.1` `exec` resolves `<rt_root>/<id>/status` first and then reads **`<rt_root>/<id>/config.json`** (NOT `<bundle>/config.json`). Previously, `CrunRuncDriver.Exec` discarded `stderr` classification whenever `opts.Stderr != nil` (masking runtime `error loading config.json` / missing-container errors as guest `ExitCode: 1`), and `Controller.Exec` checked only SQLite state instead of live `Driver.State == running` + `strata-init: ready`.
2. **NOT proven (open):** The underlying reason `<rt_root>/<id>/config.json` was missing or unreadable right after the cold VM boot is **not proven** (e.g., cold loopback XFS / page-cache ordering or `crun` state visibility latency). Therefore this issue is recorded as **MITIGATED** (also tracked in `.agent/memory/BLOCKERS.md` `B004`), not root-caused to closure.
3. **Cold-boot flake hunt (2026-12-05, S046 & 2026-12-13 acceptance):** Stopped VM (`./scripts/vm.sh down`), booted cold (`./scripts/vm.sh up`), and immediately ran `TestExecStressImmediatelyAfterLifecycleTransitionsVM` (`N=50` post-transition execs) + `scripts/demo-s3b.sh` **3 consecutive times** on both 2026-12-05 and 2026-12-13 (`COLD_BOOT_HUNT_EXIT=0`; `<rt_root>/<id>` consistently showed `[config.json seccomp.bpf status]`).
   - *Resolved concurrent `Reconcile` race:* The intermittent `re-StartSandbox` failure (`cannot mkdir 'proc': Permission denied`) observed during earlier S046 runs was root-caused on 2026-12-13 to `RunReconcileLoop`'s periodic `Controller.Reconcile` scanning `ListAll` outside `lockSandbox` and running `overlays.Reconcile` with stale `activeIDs` while a concurrent `StartSandbox` had just mounted `rootfs`. Initially mitigated via a global `RWMutex` and later redesigned cleanly (`F2`) with non-blocking per-sandbox `tryLockSandbox` / `tryLockIdleSandbox` guards passed into `overlays.ReconcileWithGuard`, `net.ReconcileWithGuard`, and orphan sweeps (`TestControllerReconcileDoesNotRaceConcurrentStart`).

## Concurrency & Lock Order (`stratad` Runtime)

- **Zero global lifecycle locks:** `Controller` holds NO daemon-wide mutex across sandbox operations. Each sandbox has its own `sync.Mutex` (`Controller.lockSandbox`), allowing independent sandboxes to run `Start`, `Stop`, `Exec`, `Pause`, `Resume`, `Evict`, and `Hydrate` concurrently without cross-sandbox starvation.
- **No network I/O under locks or SQLite transactions:**
  - Webhook delivery (`RunPreStart`, `DeliverOnce`) writes pending intent in SQLite, releases `Controller.lockSandbox` (and all SQLite transactions), executes HTTP requests, and updates DB outcome afterwards.
  - `hooks.EnsurePostStopReadyForEvict` and `PostStop` read DB delivery state only (written by `Stop` or the out-of-band retry worker); they never perform network I/O during `Evict`.
  - Eviction (`CreateSync` / `VerifyRestorable`) and hydration (`HydrateCheckpoint`) mark an in-flight network operation (`setNetOpActive`) and release `Controller.lockSandbox` across all `BlobStore` transfers, re-acquiring per-sandbox locks solely for local state transitions and filesystem swaps.
- **Non-blocking `Reconcile`:** `Controller.Reconcile` uses `tryLockSandbox` / `tryLockIdleSandbox` across every sandbox and resource sweep (`runtime_containers`, `cgroups`, `net.ReconcileWithGuard`, `overlays.ReconcileWithGuard`, trash sweep). Sandboxes with an active lock, `pre_start` hook, or `BlobStore` transfer are treated as active and skipped immediately so a slow store or webhook on sandbox A never stalls `Start`/`Stop`/`Exec` or `Reconcile` on sandbox B.
- **Deadlock-free Lock Acquisition DAG:**
  1. `Controller.lockSandbox(sandboxID)` — per-sandbox lifecycle transitions, overlay/cgroup/runtime ops
  2. `gc.OwnerLocks` — `RLockOwner` for checkpoint/restore/clone/diff; `LockOwner` for GC
  3. `checkpoint.Service.lockSandbox` / `restore.Service.lockSandbox`
  4. `sandbox.FSWriterLocks` — shared `RLockFSWriter` for Home API writers; exclusive `LockFSWriter` for evict/restore/hydrate/purge
  5. `store.Store` SQLite transactions (`SetMaxOpenConns(1)`)

**Mitigation:**
- [`CrunRuncDriver.Exec`](../internal/runtime/crun_runc.go) always tees up to 8 KiB of `stderr` via a bounded buffer regardless of `opts.Stderr`, surfacing `ErrNotFound` and `ErrTransient` cleanly.
- [`Controller.Exec`](../internal/runtime/controller.go) and `Controller.ExecPTY` wait for `StateRunning`, live `StatusRunning`, and `strata-init: ready` in `console.log` before executing, and perform bounded exponential-backoff retries **only** on classified `ErrTransient` errors while live container state remains `StatusRunning`. Non-zero guest exit codes and stopped containers fail immediately without retry.

**What to capture if it ever recurs:**
1. Directory listing and `stat` output for `<rt_root>/<id>/` (`status`, `config.json`, `seccomp.bpf`) plus the contents of `status` (and `<sandboxesDir>/<id>/upper` `stat` if `create` fails).
2. `crun --root <rt_root> state <id>` output and `<sbDir>/logs/console.log`.
3. `stratad` stderr/logs with microsecond timestamps around `:start` and `exec`.
4. `dmesg -T | tail -n 50` inside the host/VM to check for loopback XFS writeback stalls or AppArmor denials.

## Streamed Non-Interactive Exec (`POST /v1/sandboxes/{id}/exec`)

`internal/exec` exposes `POST /v1/sandboxes/{id}/exec` accepting `{cmd[], env, cwd, user?, timeout_s, tty:false}`:

- **Argument-vector only (`cmd[]`):** Never wrapped in `sh -c` by `stratad`. Rejects `tty: true` (directing callers to WebSocket `/terminal`), invalid `env` keys/values, non-absolute `cwd`, unverified/unknown `user` specs, and out-of-range `timeout_s` (default `30s`, max `600s`).
- **Default user & resolution:** When `user` is omitted (or matches `sandbox.username`), commands execute as the sandbox's unprivileged `uid:uid`; `"root"` resolves to `"0:0"`; explicit numeric `uid[:gid]` is validated within `[0..65534]`.
- **Stream formats:** Emits base64-encoded binary-safe `stdout` / `stderr` frames followed by `truncated` (once if combined output exceeds `4 MiB` by default), `error` (`exec_timeout` / `exec_failed`), and terminal `exit` (`exit_code`, `duration_ms`, `timed_out`) frames as **NDJSON** (`application/x-ndjson`, default) or **SSE** (`text/event-stream` via `Accept: text/event-stream` or `?format=sse`).
- **Process-tree cleanup:** `CrunRuncDriver.Exec` passes `--pid-file` to `crun`/`runc exec` and on timeout or client disconnect walks container-PID-namespace-verified descendants in `/proc` (`killExecTree`, never signaling `strata-init` PID 1) alongside killing the runtime process group so backgrounded child processes cannot leak inside the sandbox.
- **Activity tracking:** Exec invocations update `sandboxes.last_activity_at` (`TouchActivity`) for downstream idle detection.

## Interactive WebSocket Terminal (`GET /v1/sandboxes/{id}/terminal`)

`internal/pty` exposes `GET /v1/sandboxes/{id}/terminal` over WebSocket (`github.com/coder/websocket`):

- **Console-socket PTY allocation:** `CrunRuncDriver.ExecPTY` runs `crun`/`runc exec --tty --console-socket <sock> --pid-file <pidfile>` inside a private `0700` temp directory and receives the container PTY master file descriptor over `AF_UNIX` `SCM_RIGHTS`.
- **Protocol frames:**
  - Client → Server: `data` (base64 `data` or `text`, or binary WebSocket frames), `resize` (`cols` 1..1000, `rows` 1..500 via `TIOCSWINSZ`), `signal` (strictly allow-listed `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`, `SIGSTOP`, `SIGCONT`, `SIGWINCH`, `SIGKILL`), and `ping`.
  - Server → Client: `ready` (`session_id`, negotiated `cols`/`rows`, `reattached`), `data` (with `replay: true` when reattaching buffered output), `pong`, `error`, and `exit`.
- **Signal isolation:** Signals query `TIOCGPGRP` on the PTY master and target the foreground process group (so `SIGINT` interrupts a foreground command like `sleep` without killing the interactive shell), strictly after checking `/proc/<target>/ns/pid == /proc/<initPID>/ns/pid` and refusing PID 1 (`strata-init`).
- **Session grace & caps:** Detached PTY processes survive WebSocket disconnects for `session_grace_s` (default `60s`, configurable up to `600s`) with a 256 KiB output replay ring buffer, while enforcing per-sandbox concurrent session limits (`4` default → HTTP `429`), token-bucket input/output rate limits, debounced `last_activity_at` updates, and immediate teardown via `Controller.RegisterStopHook` when a sandbox stops.

## Daemon-Mediated Home API (`internal/home`)

Every caller accesses sandbox home directories (`/v1/sandboxes/{id}/home/...`) exclusively through `stratad`, never via direct host filesystem paths:

- **Descriptor-rooted `openat2` confinement:** Every directory step, read, write, move, and delete opens `sandboxes/<id>/home` and traverses components with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`. Intermediate directory swaps by a hostile sandbox user fail in-kernel with `ELOOP`/`EXDEV` rather than escaping the jail.
- **Special-file protection:** Regular file opens use `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY` followed by `fstat`. FIFOs, Unix domain sockets, block/char devices, and symlinks are never followed and never block the daemon, returning HTTP `415 unsupported_file_type` (while `GET /home/tree` reports them with `unsupported: true` and `"unsupported_special"`).
- **Strong-enough ETag choice:** `ETag` is computed as `"<hex(sha256(size:mtime_sec:mtime_nsec:ctime_sec:ctime_nsec:ino)[:16])>"`. Hashing inode + size + nanosecond mtime/ctime detects byte rewrites, metadata changes, and atomic file replacements without exposing raw host inode numbers to tenants.
- **Atomic writes & crash recovery:** `PUT /home/files/{path}` streams uploads into `.strata-tmp-<hex>` in the target parent directory with owner `userns_uid_base + uid`, permission bits masked to `0777` (no setuid/setgid), enforces `If-Match`/`If-None-Match: *` (`RENAME_NOREPLACE`), atomically commits via `renameat2`, excludes `.strata-tmp-*` from tree listings, and cleans stale staging files at daemon startup (`CleanupAllTempFiles`).
- **Hostile filenames & bounded streaming:** `GET /home/tree` flags `invalid_utf8` (with lossless `raw_path_b64`), `contains_newline`, and `nfc_nfd_collision` per directory without aborting listings, supports deterministic base64url cursor paging, caps depth/page size, and bounds file reads/writes via 64 KiB streaming buffers.
- **Debounced inotify SSE & cold state:** `GET /home/events` watches home subdirectories via `inotify` + `/proc/self/fd/<dirFD>` pins, batches debounced change events, and emits `event: resync_required` on kernel `IN_Q_OVERFLOW`, watch-limit exhaustion, or slow-subscriber backpressure. Access to `cold`/`evicting`/`hydrating` sandboxes returns HTTP `409` (`code: hydrate_required`).

## Disk Quotas & Usage (`internal/quota`, ADR-0004 & ADR-0012)

Each sandbox gets two persistent project IDs stored in SQLite (`quota_allocations`) and released **only on purge** (`DELETE /v1/sandboxes/{id}?purge=true`):

- **`proj_id_sys`** on **both `upper/` and `work/`**: sharing the same project ID ensures OverlayFS copy-up renames (`work` → `upper`) never fail with `EXDEV` (`Read-only file system`), while tracking `system_diff_bytes` in $O(1)$.
- **`proj_id_home`** on **`home/`**: independently tracks `home_bytes` in $O(1)$.
- **Rooted labeling & kernel syscalls:** Directory trees are recursively tagged with `FS_XFLAG_PROJINHERIT` and `FS_IOC_FSSETXATTR` using `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (never blocking on FIFOs/devices or following symlinks). Kernel quotas are queried/set directly via Linux `SYS_QUOTACTL_FD` (`Q_XGETQUOTA` / `Q_XSETQLIM`, with `SYS_QUOTACTL` fallback via `/proc/self/mountinfo`), reporting 512-byte Basic Blocks and inodes without shelling out.
- **Combined `limits.disk_mb` enforcement (ADR-0012):** An elastic rebalancing controller sets each project's hard limit to `max(current_i, disk_mb*MiB - usage_other)` (and inode cap `max(8192, disk_mb*256)`), clamping both immediately to current usage if `system_diff_bytes + home_bytes >= limit_bytes`. Single-tree sequential writes can use 100% of `limits.disk_mb` with zero overshoot; simultaneous dual-writer bursts are clamped within one `1s` rebalance window (and synchronously before/after Home API uploads and `PATCH` limit updates).
- **`ENOSPC` & threshold events:** Inside a sandbox, exceeding disk or inode quota causes kernel `ENOSPC` (`No space left on device`) for `apt`, `dpkg`, and process writes. Over the Home API, `PUT /home/files/{path}` maps `ENOSPC`/`EDQUOT` (and `soft-du` pre-checks) to HTTP `507 Insufficient Storage` (`code: disk_quota_exceeded`). Crossing `80%`, `95%`, or `100%` of `limits.disk_mb` emits deduplicated `quota.disk_threshold` SSE events. `GET /v1/sandboxes/{id}/quota` exposes live `home_bytes`, `system_diff_bytes`, inode counts, and enforced hard limits.
- **Dev fallback (`quota.mode=soft-du`):** Logs a loud warning and walks `upper/` + `work/` + `home/` safely (never merged `rootfs/`), intended strictly for unprivileged local development.

## Console Log Capture & Exec Audit Trail (`internal/logs`, `S045`)

- **Host-only capture (`O_APPEND`, no `SIGPIPE` hazard):** Container PID 1 (`strata-init`) stdout/stderr continues writing via `crun` `O_APPEND` to `<sandboxesDir>/<id>/logs/console.log` (`0600` root, outside sandbox writable mounts/rootfs/home) so daemon restarts (`kill -9 stratad`) never break container `fd 1`/`fd 2` with `SIGPIPE`.
- **Rotation, flood protection, and redaction:** `logs.Service` tails `console.log` under `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, scrubs Bearer/Basic tokens, PEM private keys, HMAC signatures, `key=value` secrets, and common token prefixes via `log.RedactText`, enforces token-bucket flood protection (`64 KiB/s`, `256 KiB` burst, emitting `[strata: console log flood-protected; N bytes dropped]`), and rotates `captured.jsonl` (`256 KiB` × `4` segments = max `1 MiB` retained), truncating raw `console.log` only after catching up.
- **`GET /v1/sandboxes/{id}/logs` & `strata logs`:** Supports `?tail=N` (default `200`, max `10000`), `?since=<duration|RFC3339>`, and `?follow=true` streaming NDJSON or SSE (`?format=sse`), and preserves logs across sandbox stops via `Controller.RegisterStopHook(logsSvc.OnSandboxStop)`.
- **Privacy-preserving `exec_audit` (`0008_exec_audit.sql`):** Both streamed `/exec` invocations and interactive `/terminal` PTY sessions persist metadata rows in SQLite `exec_audit` (`kind`, `sandbox_id`, `owner_id`, caller `who`, redacted `argv0`, `argc`, irreversible length-prefixed SHA-256 `argv_sha256`, `sandbox_user`, `duration_ms`, `exit_code`, `timed_out`, `created_at`). Environment variables and raw command argument values are never stored in `exec_audit`.

## Integration Test Leak Detection (`internal/testharness`)

Every gated VM integration test snapshots host state via `testharness.Require(t)` and fails on `h.AssertClean(t)` if any newly created resource remains across nine categories:
- `Mounts`: strata/itest overlay, idmapped bind, or sandbox rootfs mounts.
- `NetNS`: `strata*` network namespaces.
- `Links`: `strata*` or `st-*` host/veth interfaces.
- `Cgroups`: `strata*` cgroup v2 subtrees.
- `NFTRules`: newly added nftables rules under `inet strata`.
- `TCQdiscs`: remaining HTB qdiscs/classes on strata links.
- `Processes`: surviving `stratad` or `strata-init` processes.
- `TestDirs`: leftover `itest-*` directories under `<DataDir>/tmp` or `<DataDir>/sandboxes`.
- `QuotaProjIDs`: non-zero XFS project quota block/inode usage reported by `xfs_quota -x -c 'report -p -bi -N'` (after draining deferred XFS inode GC via `syncfs`).


