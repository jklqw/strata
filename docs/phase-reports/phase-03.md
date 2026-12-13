# Phase S3 Report — Sandbox Runtime (`phase/03-runtime`)

> **Date:** 2026-12-13
> **Branch:** `phase/03-runtime` (branched from `main` / `phase-02-done` at `a04c80b`)
> **Plan IDs:** `S029`–`S048` (plus `ADR-0011`, `ADR-0012`, `273f777`, `5e10aac`, and 2026-12-13 post-reinstall & acceptance fixes)
> **Status:** Complete — all §20 Phase S3 acceptance criteria, host gates, gated VM suites, demos, 20x warm start benchmark, and 3-round cold-boot flake hunt verified green on 2026-12-13; awaiting human confirmation before `--no-ff` merge to `main`.

## What Shipped

- **OverlayFS Mount Manager (`S029`, `0096e2e`):** `internal/overlay` (`X-mount.idmap` per-sandbox lower bind mounts, `redirect_dir=off,metacopy=off,index=off,xino=off`, 4095-byte mount option cap, `sandbox_mounts` SQLite intent tracking, `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`, rollback & `Reconcile`).
- **Sandbox Model, Layout & API (`S030`, `40c3361`):** `internal/sandbox` (strict §9.1 validation, `0711` traversal-safe sandbox dirs, `upper`/`work`/`home` pre-ownership, soft-delete vs audited purge, CRUD endpoints in [`api/openapi.yaml`](../../api/openapi.yaml), `pkg/client` methods).
- **SubID Pool & User Namespace Mapping (`S031`, `5dfeba9`):** `internal/userns` (`subid_allocations` SQLite pool avoiding host `/etc/subuid`/`/etc/subgid` & system IDs, purge-only release guard, root `/proc/<pid>/{uid,gid}_map` helper).
- **Hardened OCI Bundle & Seccomp (`S032`, `0db0766`, `b061798`):** `internal/oci` + [`deploy/seccomp.json`](../../deploy/seccomp.json) (Docker default caps minus `CAP_NET_RAW`/`MKNOD`/`AUDIT_WRITE`/`SETFCAP`, cleared `Ambient`/`Inheritable` so unprivileged users have `CapEff=0`, blocked `clone3` + `clone` `CLONE_NEW*`, masked/readonly kernel paths, device allowlist, bounded `/tmp` & `/dev/shm`, `RLIMIT_CORE=0`).
- **OCI Runtime Driver & Readiness (`S033`, `4b0b83e`, `273f777`):** `internal/runtime` (`CrunRuncDriver` for `crun`/`runc`, `runtime_containers` intent table, stderr teeing + `ErrTransient` classification, `waitForExecReady` + PID-bound `.strata-init-ready` marker).
- **PID 1 Supervisor (`S034`, `ceb6679`):** `cmd/strata-init` (static `CGO_ENABLED=0` init ignoring untrusted container env, `openat2`-atomic `/etc/{group,passwd,shadow}` setup, `visudo -cf -` verified `0440` sudoers, non-recursive `/home/<username>` ownership, zombie reaping via `wait4`, signal forwarding with grace period, `strata-init: ready`).
- **Cgroups v2 Manager & OOM Watcher (`S035`, `a8dbd02`):** `internal/cgroup` (`openat2`-rooted `/sys/fs/cgroup/strata.slice/<id>.scope`, `memory.max`/`memory.high`/`memory.swap.max=0`/`memory.oom.group=1`, clamped `cpu.max.burst` + `cpu.max`, `pids.max`, `Freeze`/`Thaw`, `strata-daemon.slice` `memory.min`, `inotify` `memory.events` → `sandbox.oom` SSE, live `PATCH` limits).
- **Lifecycle State Machine & Crash Recovery (`S036`, `28bbc61` + 2026-12-13 `opMu` fix):** `internal/runtime/controller.go` (§11.1 CAS transitions, `:pause`/`:resume`/`:restart`, synchronous + periodic `Reconcile` preserving running containers across `kill -9 stratad`, unwinding mid-transition states, sweeping orphans without touching foreign resources, serialized via `opMu` vs concurrent lifecycle ops).
- **Pure-L3 Routed Networking, DNS & Firewall (`S037`, `S038`, `ADR-0011`, `49f0a99`, `673cbe6`):** `internal/net` + `internal/nft` (`/32` P2P veths on dummy `strata0`, persistent `IPAM`, host DNS forwarder bound strictly to `10.88.0.1:53` with source CIDR + rate limit, exclusive `table inet strata` anti-spoof/anti-lateral/host/metadata/SMTP rules, `tc` ingress/egress shaping, `net.ipv4.ip_forward=1`, per-netns `ping_group_range`).
- **Streamed Exec & WebSocket PTY (`S039`, `S040`, `3b9929b`, `120b89b`):** `internal/exec` + `internal/pty` (NDJSON/SSE exec with PID-ns-verified descendant cleanup, WS PTY over `crun exec --tty --console-socket`, `TIOCSWINSZ` resize, PID-ns-verified `TIOCGPGRP` signals, `session_grace_s` 256 KiB replay buffer, rate/session caps).
- **Home API (`S041`, `4109ea9`, `5e10aac`):** `internal/home` (`openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`, `O_NONBLOCK|O_NOFOLLOW|O_NOCTTY` special-file refusal `415`, streaming `Range`/`ETag`, atomic `.strata-tmp-*` `PUT` with `If-Match`/`If-None-Match:*`, `renameat2` `RENAME_NOREPLACE`, cursor-paged `/home/tree`, debounced `inotify` SSE `/home/events` with `resync_required`, `409 hydrate_required`).
- **Dual XFS Project Quotas (`S042`, `ADR-0012`, `bf9178a`, `418b481`):** `internal/quota` (`upper+work` sharing `proj_id_sys`, `home` on `proj_id_home`, `SYS_QUOTACTL_FD` + `FS_IOC_FSSETXATTR`, dynamic elastic rebalancing, `quota.disk_threshold` `80`/`95`/`100%` SSE, live `PATCH`, purge-only release, `soft-du` dev fallback).
- **Port Discovery & WebSocket TCP Tunnel (`S043`, `90b63a2`):** `internal/ports` (`/proc/<init-pid>/net/{tcp,tcp6}` parsing, WS TCP tunnel dialing only DB-persisted sandbox IPv4, rate/conn caps, `CloseWrite` half-close, stop-hook teardown).
- **Sandbox CLI & Console Logs / Exec Audit (`S044`, `S045`, `c970eb4`, `5818416`):** `cmd/strata` (`create`, `ls`, `inspect`, `start`, `stop`, `restart`, `pause`, `resume`, `shell`, `exec`, `ports`, `logs`, `rm [--purge]`, completions, cross-compile) + `internal/logs` (`O_APPEND` console capture, `log.RedactText`, rotating `captured.jsonl`, `exec_audit` SQLite table).
- **Suites & Docs (`S046`–`S048`, `1f1d1e8`, `b061798`, `e018086` + 2026-12-13 verification fixes):** `s046_suite_integration_test.go`, `s047_security_integration_test.go`, `routes_contract_test.go`, `docs/{runtime,security,networking,home-api,cli,configuration}.md`, `demo-s3a.sh`..`demo-s3d.sh`.

## Deferred / Known Issues

- **Checkpoints, Encryption, BlobStore, Idle, Stats, Admission, Abuse (`S049`–`S089`):** Deferred to Phases S4–S6 per `AGENTS.md` §19.
- **`B004` — `crun exec: error loading config.json` cold-VM-boot flake (**MITIGATED**, root cause not proven):** First observed 2026-12-04 after a cold VM boot; mitigated in `273f777` (`ErrTransient` stderr teeing + `waitForExecReady` + bounded retry). Passed 3/3 consecutive cold VM boot rounds on 2026-12-05 and 3/3 consecutive cold VM boot rounds on 2026-12-13 (`TestExecStressImmediatelyAfterLifecycleTransitionsVM` + `demo-s3b.sh`), but why `<rt_root>/<id>/config.json` was missing right after that first cold boot remains unproven (documented in [`docs/runtime.md`](../runtime.md)).
- **Environment change & post-reinstall fixes (2026-12-12..2026-12-13):**
  - Host workstation reinstalled to **PikaOS 4** (`Linux 7.3.8-pikaos`, `x86_64`); `strata-dev` Lima VM (`Ubuntu 24.04.5 LTS`, `6.8.0-147-generic`, 4 vCPU, 8 GiB RAM, 20 GiB loopback XFS `/var/lib/strata` `prjquota` ON) rebuilt cleanly.
  - Bumped pinned Go from `1.27.4` to **`1.27.5`** after `govulncheck` flagged 4 newly published `1.27.4` stdlib advisories (`GO-2026-7052`, `GO-2026-7051`, `GO-2026-7049`, `GO-2026-7038`); updated `RUNSC_VERSION` in `deploy/vm/provision.sh` to `20261207.4` (`20261123.1` rotated out of upstream gVisor apt index) and added `curl --retry`.
  - Fixed real `-race` / integration bugs surfaced during full re-verification: `newSocketpairPTY` missing `SetNonblock` (`internal/pty/pty_test.go`, `5eeb7e4`), `toolchainHTTPClient` 10m download cap raised to 30m (`internal/imagebuild/toolchain.go`), `Controller.Reconcile` vs concurrent `Start`/`Stop` race fixed with `opMu sync.RWMutex` + `reconcileOne` fresh DB read (`internal/runtime/controller.go`), XFS `inodegc` settle polling in `internal/quota/quota_integration_test.go`, `MkdirAll` in `cmd/strata/sandbox_integration_test.go`, and Ubuntu mirror `/ubuntu/dists/noble/Release` URL + `apt-get` IPv4/timeout resilience in `s046_suite_integration_test.go` / `scripts/demo-s3c.sh`.

## §20 Phase S3 Acceptance Checklist (Verified 2026-12-13)

| Criterion | Exact Command | Observed Result | Status |
|---|---|---|---|
| Host gate (`lint`, `vet`, `-race`, `build`, `vuln`, `secrets`, `darwin`/`windows` cross-compile) | `make lint && go test -count=1 -race ./... && make build vuln secrets` + cross-builds | `0` lint issues, all tested Go pkgs uncached `-race` PASS, `0` vulns, `0` leaks (`78 commits`), `darwin/arm64` & `windows/amd64` OK | **PASS** |
| Warm start `alice` `<= 3 s` (`p95` over 20 starts) | Python Unix-socket benchmark (`ubuntu-24.04@1.0.1`, `xfs-prjquota`, `20` warm `:start`/`:stop` cycles) | `n=20 min=77.8ms p50=86.5ms p95=99.3ms max=313.4ms` (`p95 <= 3000ms`) | **PASS** |
| Cold-boot `crun exec` flake hunt (`3` rounds) | `for r in 1 2 3: ./scripts/vm.sh down && ./scripts/vm.sh up` -> `TestExecStressImmediatelyAfterLifecycleTransitionsVM` + `demo-s3b.sh` | `COLD_BOOT_HUNT_EXIT=0`; 3/3 rounds PASS (`22.54s`/`12.06s`/`13.93s` + 3x `demo-s3b.sh`), `[config.json seccomp.bpf status]` present | **PASS** |
| `apt install` persists across stop/start | `TestS046LifecycleAptPersistenceLimitsIsolationHomeAndKill9VM` (and `-count=3`) inside `STRATA_ITEST=1` | `apt-get install jq` persisted across `:stop`/`:start` (`jq -n 2+3` = `5`); 3/3 consecutive passes (`338.300s`) | **PASS** |
| Resource limits enforced (memory/OOM+SSE, CPU, PIDs, XFS disk quota, live PATCH, `tc`) | `TestS046...` + `internal/{cgroup,quota,nft}` + `demo-s3b.sh` + `demo-s3d.sh` | `cgroup` (`9.455s`), `quota` (`8.142s`, 5/5 in `17.003s`), `nft` (`25.585s`), `demo-s3b`/`demo-s3d` PASS | **PASS** |
| Sandboxes mutually isolated (L3 `/32`, no sandbox↔sandbox/host/metadata/SMTP, internet egress OK) | `TestS046...` + `internal/{net,nft,ports}` + `demo-s3c.sh` | `net` (`3.512s`), `nft` (`25.585s`), `ports` (`3.734s`), `demo-s3c.sh` PASS | **PASS** |
| Home API path/symlink/special-file/atomic/ETag/SSE safety | `STRATA_ITEST=1 go test ... ./internal/home` + `demo-s3d.sh` | `ok github.com/jklqw/strata/internal/home 1.871s` (incl. `FuzzValidateRelativePath`, `415` on symlink/FIFO/socket) | **PASS** |
| Container escape & security suite (§13.3 runtime) | `TestS047ContainerEscapeAndIsolationVM` (part of `internal/runtime` `-p 1` run) | All `root` + `alice` escape vectors (`mount`, `unshare`/`clone3`, `ptrace`, `/proc`, `/sys`, devices, `bpf`, raw sockets, `CapEff=0`) blocked; `ok internal/runtime 228.169s` | **PASS** |
| Zero leaks after `kill -9` & soak (`30` cycles) | `TestLifecyclePauseResumeRestartAndReconcileKill9VM`, `TestS046...`, `TestS046Soak30CyclesZeroLeaksAndFDMemoryStabilityVM`, `testharness` | Zero leaked mounts/netns/veths/cgroups/nft/tc/procs across all 17 VM packages; soak delta `+0` FDs, `+0` goroutines, `-176 KB` RSS | **PASS** |
| Image base + 5 toolchains composability in VM | `TestUbuntu2404BaseRecipeLiveVM\|TestToolchainComposabilityMatrixLiveVM` | `ok github.com/jklqw/strata/internal/imagebuild 1435.917s` (`ubuntu-24.04@1.0.1` + 5 singles + 10 pairs + full stack) | **PASS** |

## Demo Steps (Inside `strata-dev`)

```bash
# Ensure VM is running and cached ubuntu-24.04@1.0.1 + go exist under /var/lib/strata/cache/itest-ubuntu2404
./scripts/vm.sh up
for s in demo-s3a.sh demo-s3b.sh demo-s3c.sh demo-s3d.sh; do
  ./scripts/vm.sh exec sudo -E env "PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" bash "/workspace/strata/scripts/${s}"
done
```
