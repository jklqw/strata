# AGENTS.md — **Strata** (Sandbox Engine)

> **Audience:** an autonomous coding agent (Gemini / Codex / Claude Code / OpenCode / similar).
> **Repository:** a **new, empty repository named `strata`** (greenfield, Go).
> **Mission:** build **Strata**, a single‑host container engine that creates many **Ubuntu sandboxes from one shared, read‑only base**, stores each user's changes as **encrypted, deduplicated diffs** (checkpoints) in a pluggable blob store, keeps each user's `/home/<username>` as a separately managed directory, enforces per‑sandbox resource limits, and reports per‑sandbox usage.
> **Sister project:** **Hearth** (separate repo, built *after* Strata v0.1) is the user‑facing platform (Drive, plans, dashboard, IDE). Hearth consumes Strata only through the **contract in Appendix A**. Do not build any Hearth/Drive/WIDE functionality here.
>
> Read this whole file first. Then obey **§1 (Operating rules)** and **§2 (Memory protocol)** for the entire run. The exact work plan is **§19 (Commit plan)**. Start with **S001**.

---

## Table of Contents
0. How to use this file · 1. Operating rules · 2. Memory protocol · 3. Context · 4. Vision, goals, non‑goals, glossary · 5. Requirements · 6. Architecture & host layout · 7. Key decisions & the Phase‑0 spike · 8. Images & layers · 9. Sandbox runtime · 10. Checkpoints, encryption, blob store · 11. Lifecycle, idle, eviction, scheduling · 12. Observability & usage · 13. Security & abuse · 14. API · 15. CLI · 16. Configuration · 17. Testing, CI, dev VM · 18. Documentation deliverables · 19. Commit plan · 20. Phase acceptance · 21. Appendices (A: Hearth contract, B: commit format & checklists, C: defaults, D: open questions)

---

## 0. How to use this file

1. This file is the **source of truth for scope and order**. Work strictly in the order of §19; one plan ID (`S001`…) per commit. Do not batch IDs; do not skip IDs without recording why.
2. **MUST / MUST NOT** = hard requirement. **SHOULD** = default; deviate only with a written ADR. **MAY** = optional.
3. Items marked **VERIFY** depend on external tools/kernel behavior (OCI runtime flags, kernel features, library APIs). Check official docs, `--help`, or run an experiment, then record the verified fact in `docs/` and `CONTEXT.md`. Never rely on memory for these.
4. **Phase 0 is a spike.** Several core design choices (runtime, user‑namespace strategy, disk‑quota mode) are *hypotheses* until the spike proves them. Where the spike contradicts this file, **trust the spike**, write an ADR, and continue with the adapted plan.
5. If a plan item is impossible as written, write an ADR proposing the replacement, mark it in `PROGRESS.md`, and continue.

---

## 1. Operating rules (non‑negotiable)

- **R1 Small verified commits.** One logical change per commit; every commit leaves `make lint test build` green (integration tests are gated, see §17). Never commit a broken build.
- **R2 Conventional Commits** with footer `Plan-Commit: Sxxx` (format in Appendix B).
- **R3 Memory first, memory last.** Read `.agent/memory/*` at session start; update `PROGRESS.md` in the *same commit* as the work; write a session log at the end. Write memory *before* the context window runs out.
- **R4 Tests travel with code.** Unit tests at minimum; security‑relevant code needs negative tests; privileged code needs gated integration tests.
- **R5 Docs travel with code.** API/CLI/config/behavior changes update `docs/`, OpenAPI, `README`, and config reference in the same commit.
- **R6 Never lie about verification.** Do not claim a test passed unless you ran it this session; log the exact command and result. If root/Linux/kernel features are unavailable, say so, skip with an explicit reason, and add a `BLOCKERS.md` entry.
- **R7 No secrets in git/logs/memory.** Use placeholders in examples; gitleaks in CI.
- **R8 Branching.** One branch per phase: `phase/NN-name`. Merge to `main` with `--no-ff` only after the phase acceptance checklist (§20) passes. Never force‑push, never rewrite published history, never commit directly to `main`. Push only if a remote exists and you are allowed.
- **R9 Privileged code is dangerous.** The daemon runs as root. Any code touching mounts, namespaces, cgroups, netlink, nftables, or user files **MUST** be: small, reviewed against §13, covered by negative tests, and **path‑safe** (`openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`, no string path concatenation from user input, no TOCTOU).
- **R10 Idempotency & crash safety.** Every lifecycle step must be safe to retry; the daemon must **reconcile** to a sane state after `kill -9` at any point (no leaked mounts, netns, cgroups, veths, nft rules).
- **R11 No data loss.** Never delete user data (upper, home, checkpoints, chunks) without: durable checkpoint (when applicable) + explicit purge request + audit event. GC only deletes unreferenced chunks after a grace period.
- **R12 Pluggable boundaries.** Strata MUST NOT know about Drive, plans, billing, or website users. It knows `owner_id` (opaque string), limits (numbers), a `BlobStore`, a `KeyProvider`, and optional signed hooks.
- **R13 Least privilege.** Sandboxes get no host mounts, no privileged mode, no Docker socket (there is none), no access to the management network. Capabilities, syscalls, and devices are allow‑listed.

### 1.1 When blocked
Choose the safest reasonable default, record it in `DECISIONS.md` (+ `BLOCKERS.md` if human follow‑up is needed), and continue with unblocked work. Ask the human only for: real credentials, paid decisions, destructive/irreversible actions, or expensive‑to‑reverse choices (batch in `QUESTIONS.md`).

### 1.2 Definition of Done (commit)
- [ ] `make lint test build` green (log commands + results)
- [ ] New behavior tested; security‑relevant behavior has negative tests
- [ ] Docs/OpenAPI/config reference updated
- [ ] No orphan TODO (each has a `BLOCKERS.md`/`PROGRESS.md` entry)
- [ ] `PROGRESS.md` ticked; `CHANGELOG.md` "Unreleased" updated for user‑visible changes
- [ ] Commit message per Appendix B incl. `Plan-Commit`

### 1.3 Definition of Done (phase)
All phase commits done **and** §20 checklist passes **and** `docs/phase-reports/phase-NN.md` exists (what shipped, deferred, known issues, demo steps).

---

## 2. Memory protocol

Maintain persistent memory in `.agent/memory/` (create in S001):

| File | Purpose | Cadence |
|---|---|---|
| `MEMORY.md` | Index + ≤ 80‑line "state of the world" (what exists/works, current phase, how to run, top risks). **Read first.** | session start/end |
| `PROGRESS.md` | Checklist of every plan ID: `[ ]` todo · `[~]` doing · `[x]` done (+ git SHA + date) · `[!]` blocked · `[-]` skipped (+ reason) | **every commit** |
| `DECISIONS.md` | Append‑only decision log (date, context, options, choice, consequences) linking `docs/adr/*` | when deciding |
| `CONTEXT.md` | Verified facts (kernel features, tool flags, host quirks, library APIs, gotchas) | when learned |
| `BLOCKERS.md` / `QUESTIONS.md` | Open problems / batched questions with the default you chose | when needed |
| `COMMANDS.md` | Verified copy‑paste commands, marked *verified on <date>* | when verified |
| `PATTERNS.md` | Code conventions you established (errors, logging, test helpers, privileged‑op wrappers) | when set |
| `sessions/SESSION_YYYYMMDD_HHMM.md` | Per‑session log | start + end |

Rules: (1) read order at start: `MEMORY` → `PROGRESS` (next undone ID) → `BLOCKERS` → last session → `DECISIONS` skim. (2) **Write‑ahead log**: before a risky/long step note "about to: …"; after, note the result. (3) Keep it compact; move detail to ADRs/docs. (4) No secrets. (5) Memory is committed in the same commit as the work; pure housekeeping may use `chore(memory)` commits without a `Plan-Commit` footer. (6) Record failures and dead ends ("tried X, failed because Y").

Session log template:
```md
# Session 2026-11-27 10:05
**Start:** next = S006   **Goal:** S006–S007
## Log
- 10:07 about to: build overlay prototype with 20 sandboxes
- 10:40 done: result → docs/spike/overlay.md; `free -m` before/after recorded
## Decisions / Problems / Verified commands
## Next session should start with: S008
```

---

## 3. Context

Greenfield. No existing code. Language: **Go** (latest stable; VERIFY and pin in `go.mod` + `.tool-versions`). Target OS: **Linux only** (daemon); the CLI/client libraries SHOULD build on macOS/Windows (client only). Recommended host: Ubuntu 24.04 LTS, kernel ≥ 6.1, cgroup v2, systemd.

Related repos (for context only — you will **not** modify them): **Drive** (`jklqw/Drive`, FastAPI cloud drive with encryption, quotas, folders) and **WIDE** (`jklqw/WIDE`, web IDE) will be wired together with Strata by **Hearth**. The only coupling you must honor is **Appendix A**.

---

## 4. Vision, goals, non‑goals, glossary

**Vision.** Give every user their own persistent Ubuntu machine ("sandbox") at a tiny fraction of the cost of a VM, by sharing one base image, storing only per‑user differences, and aggressively reclaiming resources when idle.

**Goals**
1. All sandboxes share **one read‑only Ubuntu base** (+ optional shared **toolchain layers**) → one copy on disk, one copy in page cache.
2. Per‑sandbox **System Diff** (OverlayFS upper) + **Home** (`/home/<username>`) are the only per‑user state.
3. **Checkpoints**: content‑defined‑chunked, compressed, **client‑side encrypted**, deduplicated *within one owner*, stored via `BlobStore`.
4. **Resource efficiency**: cgroups v2 limits, idle auto‑stop, freeze, warm→cold eviction (local disk reclaimed once durable), shared caches, admission control.
5. **Username parity**: the in‑sandbox Linux username equals the caller‑supplied username; UID is stable.
6. **Per‑sandbox usage reporting**: memory, CPU, pids, I/O, network, disk (home, system diff, checkpoints).
7. Strong isolation suitable for **untrusted users with root inside** (via user namespaces or gVisor — decided in the spike).
8. A clean **HTTP API + CLI** so Hearth (or anyone) can drive it.

**Non‑goals (v0.1):** multi‑host clustering; live process checkpoint (CRIU); Docker/Podman‑in‑sandbox; GPU; systemd as PID 1 inside sandboxes; Windows/macOS daemons; billing; user auth/plans (caller's job); lazy‑loading/FUSE rootfs; IPv6.

| Term | Meaning |
|---|---|
| **Owner** | Opaque string identifying a tenant (a Hearth user). All data is namespaced by owner. |
| **Sandbox** | One Ubuntu environment: spec + System Diff + Home + state. |
| **Image** | Versioned, ordered list of immutable **layers** (base + toolchains). |
| **Layer** | Content‑addressed read‑only directory tree shared by all sandboxes. |
| **System Diff / upper** | Per‑sandbox writable overlay layer (everything changed outside home). |
| **Home** | Per‑sandbox directory bind‑mounted at `/home/<username>`; managed separately from the System Diff. |
| **Checkpoint** | Encrypted manifest + chunks capturing System Diff and/or Home at a point in time. |
| **Warm / Cold** | Stopped with local data present / stopped with local data evicted (durable only in BlobStore). |
| **BlobStore** | Interface to durable opaque‑blob storage (local FS now; Hearth supplies a Drive‑backed one). |
| **KeyProvider** | Interface supplying per‑owner key material. |
| **Hook** | Signed HTTP callback (`pre_start`, `post_stop`) letting a caller hydrate/flush home data. |

---

## 5. Requirements

### 5.1 Functional
- F1 Build/verify **images** (Ubuntu LTS base + composable toolchain layers) with deterministic metadata.
- F2 Create/list/inspect/update/delete sandboxes with spec: `owner_id, name, username, uid(optional), image, toolchains[], limits, idle_policy, env, hooks`.
- F3 Lifecycle: start, stop, restart, pause/resume (freeze), evict (to cold), hydrate (to warm), delete (soft) / purge (hard).
- F4 Exec (non‑interactive, streamed) and interactive terminal (PTY over WebSocket).
- F5 Networking: isolated per sandbox; outbound internet; no sandbox↔sandbox; no access to host/management; listening‑port discovery; **WebSocket TCP tunnel** to a sandbox port.
- F6 **Home API** (tree/read/write/delete/move/events) operated by the daemon on the sandbox's home directory (so co‑located callers never touch privileged paths directly).
- F7 Checkpoint/restore/clone/diff/retention for System Diff and Home.
- F8 Limits: memory (hard), CPU, pids, disk (quota), swap off, network bandwidth; live updates.
- F9 Stats/usage: live + per‑owner/per‑sandbox storage breakdown.
- F10 Events stream (SSE) and Prometheus metrics.
- F11 Admission control based on host capacity.
- F12 Idle detection → final checkpoint → stop (and optional eviction).

### 5.2 Non‑functional
- **Density:** target ≥ 50 idle sandboxes per 16 GB RAM host (measured in S085).
- **Start latency:** warm start ≤ 3 s (p95) for a bare sandbox; cold hydrate throughput documented.
- **Durability:** no acknowledged checkpoint is lost; interrupted uploads/restores resume or restart cleanly.
- **Security:** see §13; escape suite must pass.
- **Operability:** `strata doctor`, structured logs, metrics, runbooks, crash‑safe reconcile.
- **Portability of contract:** OpenAPI v1 frozen at v0.1.0; backward‑compatible additions only afterwards.

---

## 6. Architecture & host layout

```
 Caller (Hearth / CLI)
        │  REST/JSON + SSE + WebSocket   (unix socket, or mTLS TCP)
 ┌──────▼──────────────────────────────────────────────────────────────┐
 │ stratad (root daemon)                                                │
 │  api · jobs · events · scheduler · idle · stats · metrics · gc       │
 │  images/layers · sandbox mgr · overlay · runtime driver · cgroups    │
 │  net (bridge/veth/nft/tc) · home api (openat2) · ports/tunnel        │
 │  snapshot (scanner·chunker·cipher·manifest) · blobstore · keys       │
 │  store (SQLite WAL)                                                  │
 └───┬───────────────┬───────────────────────────┬─────────────────────┘
     │ OCI runtime   │ netlink/nftables/tc       │ BlobStore (local | http)
 ┌───▼────┐   ┌──────▼─────┐               ┌─────▼──────────────┐
 │sandbox │…  │ strata0    │               │ Hearth/Drive (later)│
 │ ubuntu │   │ bridge+NAT │               └────────────────────┘
 └────────┘   └────────────┘
 each sandbox = overlay(lower: image layers [+toolchains], upper, work) + home bind + cgroup + netns (+userns/gVisor)
```

### 6.1 Host data layout (`STRATA_DATA_DIR`, default `/var/lib/strata`, mode 0700 root)
```
layers/<sha256>/diff/            immutable layer trees (+ meta.json)
images/<name>/<version>.json     ordered layer digests, labels, build info
sandboxes/<id>/
    spec.json  state.json        (mirrors DB for crash recovery)
    upper/  work/                overlay dirs
    home/                        bind-mounted at /home/<username>
    rootfs/                      overlay mountpoint (merged)
    bundle/config.json           OCI bundle
    etc/{hostname,hosts,resolv.conf}   generated, bind-mounted
    logs/
cache/chunks/                    local encrypted-chunk LRU cache
tmp/                             staging (same FS as upper for atomic rename)
strata.db                        SQLite (WAL)
```
`upper/`, `work/`, `home/` MUST live on a filesystem supporting overlay upper requirements and the chosen quota mode (§9.8). `strata doctor` verifies this and whether the data dir sits on dm‑crypt/fscrypt (warn if not — plaintext of running sandboxes is on this disk).

### 6.2 Code layout
```
cmd/stratad  cmd/strata  cmd/strata-init
internal/{api,jobs,events,store,config,log,host,images,layers,imagebuild,sandbox,overlay,
          runtime,oci,userns,cgroup,quota,net,nft,home,exec,pty,ports,
          keys,crypto,blobstore,chunker,manifest,snapshot,checkpoint,restore,gc,
          sched,idle,stats,metrics,abuse,hooks,usage}
pkg/client   (Go client)   api/openapi.yaml   images/ (recipes)   docs/  deploy/  scripts/  spikes/  .agent/memory/
```

---

## 7. Key decisions & the Phase‑0 spike

The spike (S005–S011) **decides** these; write ADRs `docs/adr/0001…`. Hypotheses in **bold**.

| ADR | Question | Candidates | Hypothesis |
|---|---|---|---|
| 0001 | OCI runtime & isolation | **A:** `crun`/`runc` + user namespaces + idmapped overlay · **B:** `runsc` (gVisor) over host overlay rootfs · C: Podman/containerd wrappers · D: Kata/Firecracker (out of scope v0.1) | **A**, with **B** as pluggable alternative driver |
| 0002 | Control plane vs wrappers | Direct OCI bundle + runtime CLI (own overlay mounts) vs containerd snapshotter vs Podman `--rootfs :O` | **Direct bundle + runtime CLI** (needs custom `upperdir`, which Docker does not expose) |
| 0003 | UID mapping for overlay under userns | idmapped mounts on layers (kernel ≥ 5.19) · chown/shift upper only · fuse‑overlayfs · gVisor (no host uid mapping problem) | decide by data; document minimum kernel |
| 0004 | Disk quota | **XFS project quota** · ext4 project quota · btrfs qgroups · loop images · soft `du` (dev only) | **XFS prjquota** prod; soft‑du dev fallback with loud warning |
| 0005 | Checkpoint unit | tar stream vs **per‑file manifest with CDC chunk lists + local file index** | **per‑file manifest** |
| 0006 | Cipher | **XChaCha20‑Poly1305** vs AES‑256‑GCM (random 96‑bit nonces) vs AES‑GCM‑SIV | **XChaCha20‑Poly1305 default; AES‑256‑GCM selectable** |
| 0007 | Dedupe scope | **per owner only** (never cross‑tenant; avoids existence oracles) | per owner |
| 0008 | Home handling | bind dir outside upper, daemon‑mediated **Home API**, hooks for hydrate/flush | as stated |
| 0009 | Toolchain layers | **non‑apt, under `/opt/strata/toolchains/<name>`** so layers compose without dpkg conflicts | as stated |
| 0010 | API style | **REST/JSON + SSE + WS, OpenAPI‑first** | as stated |

### 7.1 Spike deliverables (each a doc under `docs/spike/` with raw numbers + the commands that produced them)
- **Host probe:** kernel, overlayfs, userns, idmapped mounts, cgroup v2 controllers (`memory cpu io pids cpuset`), nftables, available runtimes, FS types and quota support.
- **Overlay sharing:** N = 1, 10, 20 sandboxes from one lower; measure `free -m`, PSS/RSS, page‑cache growth, disk usage; prove one lower copy is shared.
- **Runtime A:** root‑in‑sandbox with userns; `apt install`, `useradd`, `sudo`, `ping`, `curl` work; files created appear correctly in upper; uid mapping correct on lower+upper; start time.
- **Runtime B:** same via `runsc`; compare perf (`fio`/`sysbench` quick), page‑cache sharing, start time, compatibility gaps.
- **Quota:** XFS project quota enforcement on upper+home; ext4 alternative; failure modes (ENOSPC behaviour inside sandbox); measurement cost.
- **Checkpoint prototype:** upper with whiteouts, opaque dirs, xattrs, hardlinks, symlinks, sparse files, unicode names → manifest → restore → byte/metadata equality; incremental run after changing a few KB in a 1 GB tree → measure bytes uploaded and wall time.
- **Report:** `docs/spike/report.md` with a decision matrix (security, density, startup, perf, kernel req., complexity) and the final ADRs. Spike code lives in `spikes/` (not shipped).

---

## 8. Images & layers

- **Layer store:** `layers/<sha256>/diff` immutable (mode 0555 root, never mutated after sealing); `meta.json` (digest, size, created, parent info, labels). Refcounted by images; GC of unreferenced layers only on explicit `strata image gc`.
- **Image:** name + semantic version + ordered `[base, toolchain?…]` digests + labels. Sandboxes are **pinned** to an image version; changing it is an explicit API call (`rebase`, experimental).
- **Base recipe `ubuntu-24.04`** (VERIFY current LTS): built with `mmdebstrap`/`debootstrap` (VERIFY) or imported from an official rootfs, inside an isolated build environment. Contains: `build-essential, git, curl, wget, ca-certificates, openssh-client, sudo, nano, vim‑tiny, tmux, htop, jq, ripgrep, unzip, zip, less, locales, tzdata, procps, iproute2, iputils‑ping, dnsutils, net‑tools, python3, man‑db` (adjust), plus `strata-init`. Locale default `C.UTF-8`.
- **Toolchain layers** (ADR‑0009): each is a diff **against the base only**, installed under `/opt/strata/toolchains/<name>/`, activated by `/etc/profile.d/strata-<name>.sh` (+ `/etc/environment` where needed). **No dpkg/apt changes** inside toolchain layers → any subset composes. Initial set: `node-lts`, `python-3.12` (uv + venv), `go`, `jdk-21`, `rust`, `php`, `ruby` (pick a reasonable subset; each with version file and test script).
- **Overlay limits:** keep ≤ 10 lower layers; mount option string length is limited (VERIFY) — use short paths or the `lowerdir+`/fd‑based mount API if needed.
- **Verification:** digest recomputed/checked on `image verify` and at first mount after daemon start; refuse to mount mismatching layers.
- **Reproducibility:** record `dpkg-query -W` SBOM per layer in `meta.json`.
- **Updating the base:** new version = new layer set; existing sandboxes keep old version until rebase (§11.6).

---

## 9. Sandbox runtime

### 9.1 Sandbox spec (API object)
```json
{
  "owner_id": "u_123",
  "name": "dev-box",                 // human label, unique per owner; also hostname base
  "username": "alice",               // Linux username inside; immutable after creation
  "uid": null,                       // optional; default stable allocation (10000+n) per owner
  "image": "ubuntu-24.04@1.0.0",
  "toolchains": ["node-lts","python-3.12"],
  "limits": {"memory_mb":1024,"cpu_millis":500,"cpu_burst_millis":1000,"pids":512,
             "disk_mb":2048,"swap_mb":0,"net_egress_kbps":20000},
  "idle_policy": {"stop_after_s":1800,"freeze_after_s":300,"evict_after_s":21600},
  "env": {"EDITOR":"vim"},
  "hooks": {"pre_start":"https://…","post_stop":"https://…","secret_ref":"…"}
}
```
Validation: `username` ∈ `^[a-z_][a-z0-9_-]{0,31}$`, not reserved (`root, daemon, bin, sys, sync, games, man, lp, mail, news, uucp, proxy, www-data, backup, list, irc, gnats, nobody, systemd-*, _apt, sshd, ubuntu, strata…`); `name` ∈ `^[a-z0-9][a-z0-9-]{0,62}$`; limits within host‑configured hard maxima; unknown toolchains rejected.

### 9.2 Filesystem
- Rootfs = overlay: `lowerdir=<toolchains…>:<base>`, `upperdir=…/upper`, `workdir=…/work`, options `redirect_dir=off,metacopy=off,index=off,xino=off` (keeps the upper simple and checkpointable; VERIFY option names/behavior on target kernel).
- `/home/<username>` ← bind of `sandboxes/<id>/home`. The home dir is **not** part of the upper; the base has an empty `/home`.
- Generated per‑sandbox files, bind‑mounted: `/etc/hostname`, `/etc/hosts`, `/etc/resolv.conf`.
- `/tmp` = `tmpfs` (size = min(25% of memory limit, 512 MiB), `nosuid,nodev`); `/var/tmp` on upper; `/dev/shm` tmpfs (size‑capped); `/proc,/sys` per OCI defaults with masked/readonly paths; minimal `/dev`.
- **Checkpoint default excludes:** `/tmp`, `/run`, `/var/cache/apt/archives/*`, `/var/lib/apt/lists/*`, `/root/.cache`, `/var/log/journal`, plus per‑sandbox excludes. (Document that `apt update` may be needed after restore.)

### 9.3 Users & PID 1 (`strata-init`)
Static Go binary baked into the base. On every start (idempotent): ensure group/user exist with `username`/`uid` (create entries in `/etc/passwd,/etc/group,/etc/shadow` if missing, locked password), shell `/bin/bash`, home `/home/<username>` (ownership fixed if wrong), passwordless `sudo` via `/etc/sudoers.d/strata-<username>` (**safe because of §9.4/§13 isolation**), set hostname, reap zombies, forward signals, then exec the configured entrypoint (default: idle `sleep infinity` supervisor; interactive sessions come through `exec`/PTY). `username` is **immutable**; "rename" = new sandbox + migrate home.

### 9.4 Isolation (decided by ADR‑0001/0003; requirements are fixed)
- Root inside the sandbox MUST NOT be host root: **unique user‑namespace mapping per sandbox** (65 536‑id range from a daemon‑managed pool) *or* gVisor.
- Capabilities: start from the Docker default set **minus** `NET_RAW, MKNOD, AUDIT_WRITE, SETFCAP` (VERIFY apt/dpkg still work), **no** `SYS_ADMIN, SYS_PTRACE (cross‑sandbox), NET_ADMIN, SYS_MODULE, SYS_RAWIO, SYS_TIME, BPF, PERFMON`; `no_new_privs` **off** only if sudo is required inside (it is) → compensate with userns + seccomp + capabilities bounding set.
- Seccomp: Docker‑default‑derived allow‑list; deny `kexec_*, init_module, finit_module, delete_module, bpf, perf_event_open, userfaultfd, keyctl, add_key, request_key, mount (except via userns‑safe cases if needed), swapon/off, reboot, open_by_handle_at, ptrace of foreign pid ns, clock_settime`, etc. Ship the profile in `deploy/seccomp.json` with tests.
- LSM: optional AppArmor/SELinux profile (`deploy/apparmor/…`), enabled if host supports; not required.
- Read‑only/masked: `/proc/{kcore,sysrq-trigger,…}`, `/sys/firmware`, etc. per OCI defaults.
- Device allow‑list: `null, zero, full, random, urandom, tty, ptmx, pts/*` only.

### 9.5 Cgroups v2 (per sandbox slice `strata.slice/<id>.scope`)
`memory.max` (= limit), `memory.high` (≈ 90%), `memory.swap.max=0`, `memory.oom.group=1`, `cpu.max` (quota from `cpu_millis`, burst via `cpu.max.burst` or weight; VERIFY), `cpu.weight`, `pids.max`, `io.max` (best effort per device), `cgroup.freeze` for pause. OOM events watched via `memory.events` → event `sandbox.oom`. Daemon itself runs in a protected slice with `MemoryMin`.

### 9.6 Networking
- Bridge `strata0` (default `10.88.0.0/16`, configurable), one netns + veth pair per sandbox, IPAM in SQLite, default route via bridge, DNS via a host‑local forwarding resolver bound to the bridge IP (upstreams configurable) — `/etc/resolv.conf` points there.
- **nftables** table `strata` (owned by daemon, reconciled at start): `forward`: **drop sandbox→sandbox**, drop sandbox→RFC1918/link‑local/metadata (`169.254.0.0/16`) **except** explicitly allowed (configurable allow‑list, default none), accept sandbox→internet; `input` on host: **drop sandbox→host** except DNS/DHCP‑equivalent on bridge IP; `postrouting` masquerade; **blocked egress ports** default `25,465,587` (SMTP) configurable; per‑sandbox conntrack and new‑connection rate limits.
- Bandwidth: `tc` (htb/tbf) on the host‑side veth from `net_egress_kbps` (ingress policing best effort).
- IPv6 disabled in v0.1. Everything torn down & reconciled by sandbox ID labels after crashes.

### 9.7 Exec, terminal, ports
- **Exec:** `POST /v1/sandboxes/{id}/exec` {cmd[], env, cwd, user?, timeout_s, tty:false} → streamed stdout/stderr/exit (chunked JSON lines or SSE).
- **Terminal:** WebSocket `…/terminal` — PTY via `runtime exec --console-socket`; messages: data, resize, signal, ping; sessions survive client reconnect for `session_grace_s`; each session updates `last_activity` (idle detection); caps: max sessions per sandbox, input/output rate limits.
- **Ports:** `GET …/ports` lists listening TCP ports (from the sandbox netns); `WS …/ports/{port}/tunnel` = raw TCP‑over‑WebSocket from the daemon to `sandbox_ip:port` (caller builds HTTP routing/auth on top).

### 9.8 Home, quota, usage
- **Home API** (daemon‑mediated, `openat2` jailed to `…/home`, ownership of created files set to the sandbox user's mapped uid/gid): `GET /home/tree?prefix=&cursor=` (path, type, size, mode, mtime, symlink target — **never followed**), `GET /home/files/{path}` (stream, `ETag`, range), `PUT /home/files/{path}` (stream → temp file → atomic rename; `If-Match`/`If-None-Match`; mode; size caps), `DELETE`, `POST /home:move`, `GET /home/events` (SSE of changed paths via inotify/fanotify with debounce and overflow → `resync_required`). Works when running or stopped‑warm; cold → `409 hydrate_required`.
- **Disk quota (ADR‑0004):** one project/quota id per sandbox covering `upper+home` (limits in `limits.disk_mb`); `usage.disk` reports `home_bytes`, `system_diff_bytes` separately (per‑tree accounting via incremental scanner or per‑dir project IDs). ENOSPC behavior documented.
- Quota *policy* (what happens at 100%) belongs to the caller; Strata only enforces limits and emits `quota.disk_threshold` events at 80/95/100%.

---

## 10. Checkpoints, encryption, blob store

### 10.1 What a checkpoint is
A checkpoint captures **System Diff** (`upper/`) and/or **Home** at a point in time as:
1. a **file manifest** — per path: type, mode, uid/gid (**stored unmapped** relative to the sandbox, never host ids), size, mtime_ns, xattrs (allow‑listed; overlay whiteouts/opaque markers stored as explicit entry kinds), hardlink groups, symlink target, and an ordered **list of chunk IDs**;
2. the **chunks** — content‑defined (FastCDC; VERIFY lib; target avg 1 MiB, min 256 KiB, max 4 MiB), compressed (zstd, skip for incompressible), then encrypted.

Per‑file chunk lists give incremental checkpoints without tar streams: unchanged files reuse their previous chunk lists; unchanged chunks are never re‑uploaded (`BlobStore.Check`).

### 10.2 Scanner & consistency
- Per‑sandbox **local file index** (path → inode, size, mtime_ns, ctime_ns, chunk list); a file is re‑hashed only if `size/mtime/ctime/inode` changed.
- Modes: **best‑effort live** (read each file; if `mtime/size` changes during read, retry ≤ 3 then record as "volatile"), and **consistent** (`cgroup.freeze` the sandbox during the metadata scan, bounded by `freeze_timeout_s`, then thaw and read chunks from a reflink/hardlinked staging view if the FS supports reflinks; otherwise from live files with the retry rule).
- Always `sync` the upper FS before a stop‑time checkpoint.
- Excludes per §9.2 + per‑sandbox excludes. Symlinks are stored, never followed. Device nodes other than overlay whiteouts are rejected.

### 10.3 Encryption (default design; confirm in ADR‑0006)
- **KeyProvider** (interface): `GetOwnerKey(ownerID, purpose) → 32 bytes` (+ `KeyID`, version). Providers: `local` (dev: master key file `0600`, per‑owner key = HKDF(master, "strata/owner/"+ownerID)), `http` (calls Hearth; Hearth derives from Drive's key hierarchy — Appendix A).
- Derivation (HKDF‑SHA256 from the owner key): `k_enc` (chunk encryption), `k_id` (chunk‑ID HMAC), `k_manifest` (manifest encryption), `k_index` (reserved).
- **Chunk ID** = `hex(HMAC‑SHA256(k_id, plaintext_chunk))` → deduplicates identical chunks **within one owner** while IDs are meaningless to anyone without `k_id` (no cross‑tenant oracle; ADR‑0007).
- **Blob format:** `magic("STRB") | version(1) | cipher_id(1) | key_id | nonce(24 for XChaCha20‑Poly1305; 12 for AES‑GCM) | ciphertext | tag`. **AAD** = `owner_id | chunk_id | version`. Random nonces. Test vectors committed.
- **Manifest** is itself chunked/encrypted with `k_manifest`; the manifest record carries a **monotonic sequence number** and parent manifest hash (rollback detection: restore refuses a manifest older than the highest sequence known for that sandbox unless explicitly forced).
- Integrity: decrypt failure = hard error + event `checkpoint.corrupt`; never partially restore silently.
- **Honest limits** (document in `docs/security.md`): while a sandbox runs, its plaintext is on the host disk (mitigate with dm‑crypt/LUKS or fscrypt on `STRATA_DATA_DIR`; `strata doctor` warns); the platform operator who controls the KeyProvider can decrypt. End‑to‑end user‑held keys are a future mode.
- Rotation: KEK/owner‑key rotation by re‑wrapping (provider side); chunk re‑encryption job = future (`key_id` in the blob header makes it possible).

### 10.4 BlobStore interface (Go) & conformance
```go
type BlobStore interface {
  Check(ctx, owner string, ids []string) (missing []string, err error)
  Put(ctx, owner, id string, r io.Reader, size int64) error      // idempotent
  Get(ctx, owner, id string) (io.ReadCloser, error)
  Delete(ctx, owner, id string) error
  List(ctx, owner, prefix, cursor string) (ids []string, next string, err error)
  Usage(ctx, owner string) (bytes int64, err error)
}
```
Implementations: `localfs` (default; sharded dirs `ab/cd/<id>`, atomic temp+rename, `0600`), `http` (client for the protocol in Appendix A.1). A shared **conformance test suite** runs against every implementation (including a fake Hearth server in tests). Blobs are opaque and ≤ 16 MiB.

### 10.5 Jobs, resume, retention, GC
- Checkpoint/restore/hydrate/image‑build are **jobs** (persisted, progress events, cancel, resumable: re‑run skips already‑present chunks and already‑materialized files verified by hash).
- Parallelism: configurable (default 4 uploads/downloads, bounded memory). Retries with exponential backoff + jitter; `BlobStore` errors classified (retryable/fatal/quota).
- **Retention:** per sandbox `keep_last=N` + labeled checkpoints are pinned + optional daily/weekly; deleting a checkpoint decrements chunk refcounts in the DB.
- **GC (mark & sweep):** mark all chunk IDs referenced by any manifest of an owner; sweep unreferenced chunks older than `gc_grace` (default 24 h) and **never** while a checkpoint/restore job for that owner is running. Dry‑run mode. Emits freed bytes.
- **Per‑owner usage:** unique referenced chunk bytes (post‑compression+encryption size) → `usage.checkpoints_bytes`.

### 10.6 Restore, hydrate, clone, diff
- **Restore/hydrate:** verify manifest → download/decrypt/verify chunks → materialize `upper/` (create dirs, write files via temp+rename, set mode/xattrs/mtime, recreate whiteouts and opaque dirs, map ids into the sandbox's namespace) → verify tree summary hash → atomically swap in. A failed restore leaves the previous upper untouched.
- **Clone:** new sandbox whose first state references an existing checkpoint (metadata copy; chunks shared within the same owner) → hydrate on first start.
- **Diff API:** summary of changed/added/deleted paths and sizes vs (a) base image, (b) a checkpoint, (c) now — for UI "what did I change".
- **Rebase (experimental):** at checkpoint time also record `apt-mark showmanual`, `/etc/apt/sources.list*` and enabled toolchains in checkpoint metadata; `rebase` = create sandbox on a newer image, replay package install best‑effort, report failures. Mark clearly experimental.

---

## 11. Lifecycle, idle, eviction, scheduling

### 11.1 State machine
`creating → stopped(warm) ⇄ running ⇄ paused`, `running|paused → stopping → stopped(warm)`, `stopped(warm) → evicting → cold → hydrating → stopped(warm)`, any → `error`, `* → deleting → deleted`. Transitions persisted atomically; reconcile on daemon start (§11.4). Events for each transition.

### 11.2 Idle policy (caller‑supplied per sandbox)
`idle` = no exec/terminal session, no tunnel traffic, network byte delta below threshold, CPU below `idle_cpu_pct` (default 2%) for the window.
- after `freeze_after_s` (optional): **pause** (cgroup freeze) if sessions are connected but idle; auto‑thaw on activity;
- after `stop_after_s`: **final checkpoint → stop** (hooks: `post_stop` MUST succeed before eviction);
- after `evict_after_s` (and durable checkpoint verified): **evict** to cold (delete upper/home locally, keep index metadata).
Never stop/evict while: a job is running, a hook is pending, or `keep_alive` flag set by caller.

### 11.3 Start path
`pre_start` hook (if configured; can hydrate Home) → ensure image layers present/verified → hydrate if cold → create/verify dirs and quota → overlay mount → netns/veth/nft → cgroup → OCI bundle → runtime create/start → wait readiness (`strata-init` signals) → state `running`. Failure at any step unwinds everything created in this attempt.

### 11.4 Reconcile (daemon start & periodic)
Compare DB ↔ reality (mounts, runtime state, cgroups, netns, veths, nft sets, tc). Repair or tear down orphans labeled `strata`; mark sandboxes whose runtime died as `stopped(warm)` + event `sandbox.crashed`. Never touch unlabeled system resources.

### 11.5 Scheduler / admission control
Single host. Admission on start/create: `Σ memory limits of running ≤ host_mem × mem_commit_ratio` (default 0.9, **no memory overcommit**), CPU overcommit ratio (default 4×), disk free watermark, max sandboxes. Reject with `409 capacity_exceeded` + machine‑readable `retry_after` and a list of candidate running sandboxes (caller may stop one). `GET /v1/host` returns capacity/allocations.

### 11.6 Cache management
Local encrypted‑chunk cache LRU (`cache_max_gb`); layer GC on demand; tmp cleanup at start.

---

## 12. Observability & usage

- **Per‑sandbox stats** (5 s resolution, from cgroup files + netlink + quota): `mem_current, mem_peak, mem_limit, cpu_usage_usec → cpu_percent, cpu_throttled_usec, io_read_bps, io_write_bps, pids_current, net_rx_bps, net_tx_bps, disk_home_bytes, disk_system_bytes, disk_limit_bytes, state, uptime`.
- **APIs:** `GET /v1/sandboxes/{id}/stats` (latest), `GET /v1/stats?owner=` (all sandboxes of an owner), `GET …/stats/stream` (SSE), `GET /v1/sandboxes/{id}/usage` and `GET /v1/owners/{owner}/usage` → storage breakdown: `home`, `system_diff`, `checkpoints_unique`, `shared_base (informational, not billed)`.
- **Prometheus** `/metrics`: daemon health, job queue, per‑sandbox gauges (label cardinality bounded: id + owner hash), GC, blobstore latency/errors, reconcile drift, abuse counters.
- **Events (SSE `/v1/events`, resumable via `Last-Event-ID`)**: `sandbox.state_changed, sandbox.oom, sandbox.crashed, sandbox.idle_paused, sandbox.idle_stopped, checkpoint.started|progress|completed|failed|corrupt, hydrate.progress, quota.disk_threshold, abuse.suspect, host.capacity_low, job.*`.
- Structured JSON logs with request/job/sandbox IDs; secrets/keys never logged (redaction test).

---

## 13. Security & abuse

### 13.1 Threat model (maintain in `docs/security.md`)
Container escape (kernel, runtime, mounts, `/proc`) · cross‑sandbox access (net, fs, cgroup, uid overlap) · host access via Home API/exec path traversal · key/ciphertext tampering, rollback, cross‑owner leakage · resource exhaustion (fork bomb, memory, disk, inodes, conntrack, bandwidth, log flood) · abuse (mining, spam, scanning, DDoS source, C2) · daemon API abuse (auth bypass, SSRF via hooks/tunnel) · supply chain (base image build, toolchain downloads) · crash‑induced leaks.

### 13.2 Controls (all MUST exist; each tied to tests)
1. **API auth:** unix‑socket (peer credentials, root/`strata` group) or mTLS TCP with pinned client certs / bearer tokens; deny by default; request size caps; rate limits.
2. **Isolation:** §9.4 (userns/gVisor), seccomp, capabilities, masked paths, device allow‑list.
3. **Filesystem:** `openat2` jail for Home API/exec file ops; no symlink following; reject `..`; size/path‑length caps; uid/gid always mapped by daemon.
4. **Network:** §9.6 rules; verified by tests that attempt sandbox→sandbox, sandbox→host mgmt, sandbox→metadata IP, port 25.
5. **Resource limits:** memory/cpu/pids/io/disk/inodes (quota covers inodes if supported), `RLIMIT_NOFILE`, conntrack caps, tunnel/session caps, log size caps.
6. **Crypto:** §10.3; no cross‑owner dedupe; AAD binding; rollback detection; constant‑time compares; key material zeroized after use where practical.
7. **Hooks/tunnel SSRF:** hook URLs validated (scheme allow‑list, deny private ranges unless allow‑listed), HMAC‑signed, timeouts; tunnel only to the sandbox's own IP.
8. **Abuse detection (S073):** sustained CPU ≥ 95% > N min, high new‑conn rate, many distinct destination ports (scan pattern), repeated blocked‑port hits, outbound bandwidth saturation → event `abuse.suspect` with evidence + optional auto‑throttle (lower `cpu.max`/egress) via configured policy. Strata **detects and throttles**; suspension *policy* belongs to the caller.
9. **Audit log:** append‑only record of API calls that mutate state (who/what/when/sandbox/owner), exec invocations (cmd hash + metadata, not env secrets), checkpoint/restore/purge, limit changes.
10. **Daemon hardening:** systemd unit (`ProtectSystem=strict`, `ReadWritePaths=` data dir, `NoNewPrivileges` where possible, capability bounding set limited to required ones, `MemoryMin`), logs without secrets, panic recovery, leak‑free shutdown.
11. **Supply chain:** pinned tool versions, checksums for downloaded toolchains, SBOM per layer, `govulncheck` + `trivy fs` in CI.

### 13.3 Security test suite (must pass before release)
Escape attempts as root and as user inside a sandbox: `mount`, `unshare`, `nsenter`, `ptrace`, `/proc/<host pid>`, `/proc/sysrq-trigger`, `/sys` writes, device creation, `modprobe`, raw sockets, `bpf`, cgroup escape writes, `chroot` tricks, symlink/hardlink races against Home API, `..` traversal, oversized uploads, forged/old manifest (rollback), flipped bits in chunks, wrong key/owner, cross‑owner chunk fetch, SSRF via hooks. Every attempt must fail and (where applicable) be logged.

---

## 14. API (REST/JSON, `/v1`, OpenAPI‑first in `api/openapi.yaml`)

Common: JSON errors `{code, message, details, request_id}`; idempotency via `Idempotency-Key` on POSTs; pagination via `cursor`; long operations return `202 {job_id}`; SSE for events/stats; WebSocket for terminal/tunnel. Auth per §13.2.

| Area | Endpoints |
|---|---|
| Host | `GET /healthz` · `/readyz` · `/metrics` · `GET /v1/host` · `POST /v1/gc` |
| Images | `GET /v1/images` · `GET /v1/images/{name}` · `POST /v1/images:build` (job) · `POST /v1/images/{name}:verify` · `GET /v1/toolchains` |
| Sandboxes | `POST /v1/sandboxes` · `GET /v1/sandboxes?owner=` · `GET/PATCH/DELETE /v1/sandboxes/{id}` (`DELETE ?purge=true` hard) |
| Lifecycle | `POST …:start|stop|restart|pause|resume|evict|hydrate` |
| Exec/terminal | `POST …/exec` · `WS …/terminal` |
| Ports | `GET …/ports` · `WS …/ports/{port}/tunnel` |
| Home | `GET …/home/tree` · `GET/PUT/DELETE …/home/files/{path}` · `POST …/home:move` · `GET …/home/events` |
| Checkpoints | `POST …/checkpoints` · `GET …/checkpoints` · `POST …/checkpoints/{cid}:restore` · `DELETE …/checkpoints/{cid}` · `POST …:clone` · `GET …/diff?against=` |
| Stats/usage | `GET …/stats` · `GET …/stats/stream` · `GET …/usage` · `GET /v1/owners/{owner}/usage` · `GET /v1/stats?owner=` |
| Events/jobs | `GET /v1/events` · `GET /v1/jobs/{id}` · `POST /v1/jobs/{id}:cancel` |

`PATCH` can change: `name`, `limits` (live where possible), `idle_policy`, `toolchains` (requires restart), `env`, `hooks`. `username`, `image` are immutable via PATCH.

---

## 15. CLI (`strata`)
`strata doctor | host | image build|ls|inspect|verify|gc | create | ls | inspect | start|stop|restart|pause|resume | shell <sbx> | exec <sbx> -- cmd | ports | stats [-w] | usage | checkpoint create|ls|restore|rm | clone | diff | logs | events | evict|hydrate | rm [--purge] | gc`. Talks to the daemon over the unix socket by default (`--host` for TCP/mTLS). Output: human tables + `-o json`. Shell completion. Exit codes documented.

---

## 16. Configuration (`/etc/strata/config.yaml` + env `STRATA_*`; every key documented in `docs/configuration.md` and `config.example.yaml`)
```
data_dir=/var/lib/strata            listen.unix=/run/strata/strata.sock   listen.tcp=""(off) tls.{cert,key,client_ca}
runtime.driver=crun|runc|runsc      runtime.binary=…                       userns.pool={base:200000,size:65536,count:4096}
net.bridge=strata0  net.cidr=10.88.0.0/16  net.dns_upstreams=[…]  net.blocked_ports=[25,465,587]  net.allow_private=[]
quota.mode=xfs-prjquota|ext4-prjquota|soft-du(dev only)
limits.max.{memory_mb,cpu_millis,pids,disk_mb}   sched.mem_commit_ratio=0.9  sched.cpu_overcommit=4  sched.max_sandboxes
blobstore.type=localfs|http  blobstore.localfs.path=…  blobstore.http.{url,token_file,ca}
keys.type=local|http  keys.local.master_key_file=…  keys.http.{url,token_file}
crypto.cipher=xchacha20poly1305|aes256gcm   chunk.{min,avg,max}   checkpoint.parallelism=4  gc.grace=24h
idle.defaults={…}  cache.max_gb=20  abuse.{cpu_pct,window,…}  events.ring=10000  log.level=info
```
Validate at startup (fail fast with actionable messages). Secrets only via files (`*_file`), never inline in the config example.

---

## 17. Testing, CI, dev VM

| Tier | Needs root? | Content |
|---|---|---|
| Unit | no | config, validators (usernames/limits), manifest/crypto/chunker, state machine, IPAM, scheduler math, event bus, blobstore conformance (localfs + fake http) |
| Integration (**gated** `STRATA_ITEST=1`) | **root, Linux VM** | overlay, runtime, cgroups, netns/nft/tc, quota, lifecycle, checkpoint/restore on real upper dirs, GC, reconcile after `kill -9` |
| Security (gated) | root | §13.3 suite |
| Property/fuzz | no/partial | random fs trees → manifest → restore → equal; random crash points during checkpoint/restore; path normalizer fuzz |
| Soak/perf (gated) | root | 50 sandbox churn; density; start latency; checkpoint throughput (S078, S085) |

- **Dev VM (S004):** Lima/Vagrant definition of Ubuntu LTS with required kernel/cgroup v2, an XFS loop disk mounted with `prjquota`, runtimes installed; `make vm-up | vm-test | vm-shell`. Developers on macOS/Windows run gated tests inside it. Document precisely.
- **Leak detector:** integration harness asserts, after every test, that no mounts, netns, veths, cgroups, nft rules, tc qdiscs, or processes labeled `strata` remain.
- **CI:** GitHub Actions: `lint` (golangci‑lint), `unit`, `build` (linux/amd64+arm64; CLI also darwin/windows), `govulncheck`, `gitleaks`, `openapi-lint`; a **manual/nightly privileged job** (self‑hosted or nested‑virt runner) for gated tests. If no privileged runner is available, record in `BLOCKERS.md` and make the gated suite runnable via the dev VM.
- Coverage target: ≥ 80% for non‑privileged packages; every security control has ≥ 1 negative test.

---

## 18. Documentation deliverables

`README.md` (install & quick start — see below) · `docs/architecture.md` · `docs/runtime.md` · `docs/images.md` · `docs/checkpoints.md` (+ encryption design/threat model) · `docs/security.md` · `docs/operations.md` + `docs/runbooks/*` (orphaned mounts, disk full, stuck job, restore failed, abuse event, host reboot) · `docs/configuration.md` · `docs/cli.md` · `docs/api.md` (generated from OpenAPI) · `docs/hearth-contract.md` (Appendix A, normative) · `docs/spike/*` · `docs/adr/*` · `docs/phase-reports/*` · `CHANGELOG.md` · `CONTRIBUTING.md`.

**README (finalized in S086; skeleton in S002):** what/why + diagram · requirements (kernel ≥ 6.1, cgroup v2, XFS prjquota volume, runtime binaries, nftables, disk/RAM guidance) · **quick start ≤ 10 commands** (install packages → `strata doctor` → create data volume → install daemon (`deploy/install.sh`) → `strata image build ubuntu-24.04` → `strata create --owner demo --username alice --name box1` → `strata start` → `strata shell` → `strata checkpoint create` → `strata stop`) · configuration · operations (backup, upgrade, reboot behavior) · troubleshooting (≥ 12 entries) · security notes · development (dev VM, tests, commit rules, `.agent/memory`) · license/contributing. **Validate the README by following it literally on a clean VM (S087).**

---

## 19. Commit plan (exact, ordered)

Format per item: **`Sxxx — type(scope): subject`** — contents. **✔** = verification you must run and log. Subjects are literal; bodies explain *why*; footer `Plan-Commit: Sxxx`; update `PROGRESS.md` in the same commit.

### Phase S0 — Discovery & spike  *(branch `phase/00-spike`)*
- **S001 — `chore(memory): bootstrap agent memory system`** — create `.agent/memory/*` (§2) with `PROGRESS.md` listing every Sxxx as `[ ]`; copy this file to `docs/program/AGENTS.md` and root `AGENTS.md` (this file *is* the repo's AGENTS.md). ✔ files exist.
- **S002 — `chore(repo): initialize Go module, layout, tooling and README skeleton`** — `go.mod`, directory layout §6.2, `Makefile` (`lint test build vm-*`), `.golangci.yml`, `.editorconfig`, `.gitignore`, `LICENSE` placeholder, `CONTRIBUTING.md`, README skeleton (§18), commit hooks (conventional commits check, gitleaks), `.tool-versions`. ✔ `make lint test build` green on empty packages.
- **S003 — `chore(ci): add GitHub Actions for lint, unit, build and security scans`** — job matrix, caching, govulncheck, gitleaks, openapi lint stub; manual privileged job stub. ✔ workflow validates (`act`/yamllint).
- **S004 — `chore(dev): add dev VM definition with cgroup v2, XFS prjquota disk and runtimes`** — Lima/Vagrant files, provisioning script, `make vm-up/vm-test/vm-shell`, docs. ✔ VM boots; `scripts/probe-host.sh` runs inside (or documented blocker if no virtualization).
- **S005 — `docs(spike): add host capability probe and record baseline`** — `scripts/probe-host.sh` (kernel, overlay, userns, idmapped mounts, cgroup controllers, FS/quota, nftables, runtimes) → `docs/spike/host-probe.md`. ✔ report generated.
- **S006 — `spike(overlay): measure shared-lower overlay density`** — N=1/10/20 sandboxes, memory/page‑cache/disk numbers → `docs/spike/overlay.md`. ✔ numbers recorded; shared lower proven or refuted.
- **S007 — `spike(runtime): prototype runc/crun with user namespaces and overlay rootfs`** — apt install, useradd, sudo, uid mapping, startup time → `docs/spike/runtime-a.md`. ✔ results.
- **S008 — `spike(runtime): prototype runsc over host overlay rootfs`** — same tests + perf/page‑cache comparison → `docs/spike/runtime-b.md`. ✔ results (or documented reason it could not run).
- **S009 — `spike(quota): evaluate disk quota modes`** — XFS/ext4 project quota, loop, soft‑du; ENOSPC behavior → `docs/spike/quota.md`. ✔ results.
- **S010 — `spike(checkpoint): prototype manifest, CDC chunking and encryption round-trip`** — whiteouts/opaque/xattr/hardlink/sparse/unicode round‑trip; incremental cost on 1 GB → `docs/spike/checkpoint.md`. ✔ round‑trip equality + numbers.
- **S011 — `docs(adr): record spike report and ADR-0001..0010`** — `docs/spike/report.md` decision matrix; ADRs finalized; update this plan via ADR if needed. ✔ ADR index complete; `DECISIONS.md` linked.

### Phase S1 — Foundation  *(branch `phase/01-foundation`)*
- **S012 — `feat(config): add config loader with validation and defaults`** (§16). ✔ unit tests (invalid configs fail with clear errors).
- **S013 — `feat(store): add SQLite store with migrations`** — tables: owners, sandboxes, images, layers, checkpoints, chunk_refs, jobs, events, ipam, audit. WAL, busy timeout, migration runner. ✔ unit tests; migration up on empty DB.
- **S014 — `feat(log): add structured logging with request ids and redaction`** ✔ redaction test.
- **S015 — `feat(api): add HTTP server skeleton with auth, errors and health endpoints`** — unix socket + mTLS TCP, peer‑cred check, error model, OpenAPI skeleton, `/healthz /readyz`. ✔ auth negative tests.
- **S016 — `feat(events): add event bus, SSE endpoint and persisted ring`** — `Last-Event-ID` resume. ✔ resume test.
- **S017 — `feat(cli): add strata CLI skeleton and Go client package`** — `version`, `host`, `events`. ✔ CLI tests against fake server.
- **S018 — `feat(host): add host capability checker and strata doctor`** — kernel/cgroup/FS/quota/crypto‑at‑rest warning/runtime presence. ✔ tests with fixtures.
- **S019 — `feat(jobs): add persistent job runner with progress and cancel`** ✔ crash‑resume test.
- **S020 — `test(harness): add gated integration harness and leak detector`** ✔ leak detector catches a deliberately leaked mount in a self‑test.

### Phase S2 — Images & layers  *(branch `phase/02-images`)*
- **S021 — `feat(layers): add content-addressed immutable layer store`** ✔ tests (seal, verify, tamper detection).
- **S022 — `feat(images): add image manifests and registry`** ✔ tests.
- **S023 — `feat(imagebuild): add recipe format and base builder`** (mmdebstrap/debootstrap; VERIFY). ✔ builds a minimal rootfs (gated).
- **S024 — `feat(imagebuild): add image build, ls, inspect and verify commands with SBOM`** ✔ gated test; SBOM present.
- **S025 — `feat(images): add ubuntu-24.04 base recipe`** — package set §8. ✔ boots under a plain `chroot`/runtime smoke (gated).
- **S026 — `feat(toolchains): add composable toolchain layer recipes`** — node/python/go/jdk/rust (+ tests that any subset composes and activates via profile.d). ✔ gated composability matrix test.
- **S027 — `feat(images): verify layer digests before mount`** ✔ tampered layer refused.
- **S028 — `docs(images): document images, layers and toolchains`** ✔ doc complete.

### Phase S3 — Sandbox runtime  *(branch `phase/03-runtime`)*
- **S029 — `feat(overlay): add overlay mount manager`** — lowerdir list, options per §9.2, leak‑safe unmount. ✔ gated tests incl. crash cleanup.
- **S030 — `feat(sandbox): add sandbox model, validation and create/delete API`** — spec validation (§9.1), directory layout, soft/hard delete. ✔ validator unit tests (reserved names, limits).
- **S031 — `feat(userns): add subid pool allocator and namespace setup`** (or runsc path per ADR‑0001/0003). ✔ uniqueness + leak tests.
- **S032 — `feat(oci): add OCI bundle generator with hardened defaults`** — caps, seccomp, masked paths, devices, rlimits, mounts. ✔ snapshot tests of generated config; seccomp profile committed.
- **S033 — `feat(runtime): add runtime driver interface with crun/runc implementation`** (+ runsc driver if selected). ✔ gated create/start/kill/delete tests.
- **S034 — `feat(init): add strata-init PID1 with user setup and zombie reaping`** ✔ gated test: username/uid correct, sudo works, zombies reaped.
- **S035 — `feat(cgroup): add cgroup v2 manager with OOM watcher`** ✔ gated tests: memory/pids/cpu enforced, OOM event emitted.
- **S036 — `feat(lifecycle): add lifecycle state machine with reconcile on start`** ✔ gated test: `kill -9` stratad mid‑start leaves no leaks and converges.
- **S037 — `feat(net): add bridge, veth, IPAM and DNS`** ✔ gated tests: egress works, sandbox↔sandbox blocked.
- **S038 — `feat(net): add nftables policy, bandwidth shaping and conntrack limits`** ✔ gated tests: SMTP, metadata IP and host mgmt blocked; rate limit works.
- **S039 — `feat(exec): add streamed non-interactive exec API`** ✔ tests (timeout, exit code, large output).
- **S040 — `feat(pty): add WebSocket terminal with resize, signals and session grace`** ✔ gated test: reconnect keeps session.
- **S041 — `feat(home): add home directory lifecycle and daemon-mediated Home API`** — `openat2` jail, ETag/If‑Match, SSE events with overflow handling. ✔ traversal/symlink/race negative tests; atomic write test.
- **S042 — `feat(disk): add disk quota enforcement and usage measurement`** (driver per ADR‑0004). ✔ gated: quota exceeded → ENOSPC; usage split home/system.
- **S043 — `feat(ports): add listening-port discovery and TCP-over-WebSocket tunnel`** ✔ gated test.
- **S044 — `feat(cli): add sandbox management commands`** — create/ls/inspect/start/stop/shell/exec/rm. ✔ CLI e2e (gated).
- **S045 — `feat(logs): add console log capture and exec audit trail`** ✔ rotation + redaction tests.
- **S046 — `test(runtime): add lifecycle, persistence, isolation and limits integration suite`** — apt install survives stop/start; two sandboxes isolated; limits enforced; no leaks. ✔ suite green in dev VM.
- **S047 — `test(security): add container escape and isolation test suite`** (§13.3 runtime part). ✔ all attempts blocked.
- **S048 — `docs(runtime): document runtime, isolation model and initial security notes`** ✔ doc complete.

### Phase S4 — Checkpoints & encryption  *(branch `phase/04-checkpoints`)*
- **S049 — `feat(keys): add KeyProvider interface, local provider and HKDF derivation`** ✔ tests.
- **S050 — `feat(crypto): add chunk cipher with AAD binding, versioned format and test vectors`** ✔ vector + tamper tests.
- **S051 — `feat(blobstore): add BlobStore interface, localfs and http implementations with conformance suite`** ✔ suite green for both (http via fake server).
- **S052 — `feat(chunker): add content-defined chunking and zstd policy`** ✔ dedupe‑ratio test + benchmark.
- **S053 — `feat(manifest): add encrypted file manifest format with whiteouts, xattrs and hardlinks`** ✔ round‑trip tests; sequence/rollback fields.
- **S054 — `feat(snapshot): add scanner with local file index and consistency modes`** ✔ tests (skip unchanged, volatile file handling); gated freeze test.
- **S055 — `feat(checkpoint): add resumable checkpoint job for system diff and home`** ✔ gated test; crash mid‑upload resumes without duplicates.
- **S056 — `feat(restore): add restore and hydrate job with verification and atomic swap`** ✔ gated: restored tree equals original; failed restore keeps old upper.
- **S057 — `feat(checkpoint): add retention policy and checkpoint deletion`** ✔ tests.
- **S058 — `feat(gc): add mark-and-sweep chunk GC with grace period and per-owner usage`** ✔ tests: never deletes referenced/running‑job chunks.
- **S059 — `feat(evict): add warm-to-cold eviction and cold-to-warm hydrate on start`** ✔ gated test: evict → start → identical state.
- **S060 — `feat(hooks): add signed pre_start and post_stop hooks with timeouts and SSRF guards`** ✔ SSRF negative tests; eviction blocked on hook failure.
- **S061 — `feat(clone): add clone from checkpoint`** ✔ gated test; chunk sharing verified.
- **S062 — `feat(diff): add diff API against base, checkpoint and current state`** ✔ tests.
- **S063 — `feat(rebase): record package manifest at checkpoint and add experimental rebase`** (clearly marked experimental). ✔ gated smoke test.
- **S064 — `test(checkpoint): add round-trip fuzz, crash-point and tamper tests`** — random trees incl. unicode/sparse/hardlink/whiteout; crash injection. ✔ N=500 runs green.
- **S065 — `test(crypto): add nonce uniqueness, AAD mismatch, rollback and cross-owner isolation tests`** ✔ green.
- **S066 — `docs(checkpoint): document checkpoint format and encryption threat model`** ✔ doc complete (honest limits included).

### Phase S5 — Resources, idle, scheduling, observability  *(branch `phase/05-ops`)*
- **S067 — `feat(stats): add per-sandbox stats collector`** ✔ tests with recorded cgroup fixtures; gated live test.
- **S068 — `feat(metrics): add Prometheus endpoint, stats API and SSE stream`** ✔ tests.
- **S069 — `feat(usage): add per-sandbox and per-owner usage breakdown API`** ✔ tests (home/system/checkpoints; shared base excluded).
- **S070 — `feat(idle): add idle detector with final-checkpoint auto-stop`** ✔ gated: idle sandbox stops after checkpoint; active one never does.
- **S071 — `feat(sched): add admission control and capacity API`** ✔ tests incl. rejection payload.
- **S072 — `feat(oom): add OOM policy, events and diagnostics`** ✔ gated test.
- **S073 — `feat(abuse): add abuse detectors, events and optional auto-throttle`** ✔ gated: CPU burner and port scanner detected.
- **S074 — `feat(pause): add freeze-on-idle and auto-thaw`** ✔ gated test.
- **S075 — `feat(cache): add local chunk cache with LRU eviction`** ✔ tests.
- **S076 — `feat(limits): add live limit updates`** ✔ gated test (memory/cpu/pids/disk).
- **S077 — `feat(host): add daemon protection, systemd unit hardening and resource reservation`** ✔ unit file lint + gated test.
- **S078 — `test(ops): add idle, admission, live-limit, abuse and 50-sandbox churn soak tests`** ✔ soak passes; leaks zero.
- **S079 — `docs(ops): add operations guide and runbooks`** ✔ runbooks for §18 list.

### Phase S6 — Hardening, SDKs, release  *(branch `phase/06-release`)*
- **S080 — `feat(api): finalize OpenAPI v1 and generate Go and TypeScript clients`** — publish `@strata/client` source in `clients/ts`. ✔ conformance tests; spec lint clean.
- **S081 — `feat(api): add rate limits, size caps, API versioning tests and API audit log`** ✔ tests.
- **S082 — `chore(security): run threat-model checklist and fix findings`** (§13). ✔ every threat linked to a test/mitigation in `docs/security.md`.
- **S083 — `feat(deploy): add systemd units, install script and upgrade procedure`** ✔ clean‑VM install works.
- **S084 — `feat(ops): add backup and restore of daemon state and disaster-recovery guide`** ✔ restore drill executed.
- **S085 — `perf: add benchmarks for start latency, checkpoint throughput and density`** — publish numbers in `docs/performance.md`. ✔ NFR targets met or gaps documented.
- **S086 — `docs: finalize README, architecture, CLI/API references and troubleshooting`** ✔ docs complete.
- **S087 — `test(e2e): validate clean-VM install by following the README literally`** ✔ fixes committed; transcript in session log.
- **S088 — `docs(contract): finalize hearth-contract as the normative integration contract`** (Appendix A → `docs/hearth-contract.md` + sample fake‑Hearth server for tests). ✔ contract tests green.
- **S089 — `chore(release): prepare v0.1.0`** — version, `CHANGELOG`, release notes, final `MEMORY.md`, tag. ✔ §20 all green.

---

## 20. Phase acceptance criteria

| Phase | Acceptance (all must pass) |
|---|---|
| S0 | Spike report with numbers; ADR‑0001..0010 decided; dev VM works; hypotheses confirmed or plan amended via ADR. |
| S1 | Daemon boots; API auth enforced; events/SSE resume; jobs survive restart; harness detects leaks. |
| S2 | Base + ≥ 4 toolchain layers build, verify, and compose in any subset; tampered layer refused. |
| S3 | A sandbox with username `alice` starts in ≤ 3 s warm; `apt install` persists across stop/start; limits enforced; sandboxes mutually isolated; Home API safe; escape suite passes; zero leaks after `kill -9` tests. |
| S4 | Checkpoint → evict → hydrate yields an identical sandbox; incremental checkpoint uploads only changed chunks; tampering/rollback/wrong‑key detected; per‑owner usage accurate; GC safe. |
| S5 | Idle sandboxes stop (after final checkpoint) and can be evicted; admission control rejects correctly; live limits work; stats/usage/metrics correct; 50‑sandbox soak clean. |
| S6 | OpenAPI v1 frozen; clients generated; clean‑VM README install works; threat‑model closed; contract tests pass; v0.1.0 tagged. |

---

## 21. Appendices

### Appendix A — Hearth ⇄ Strata contract (normative; becomes `docs/hearth-contract.md`)
Hearth (a different team/agent) implements the server side of A.1–A.3 and consumes the API of §14. Changing anything here requires a contract version bump and ADR.

**A.1 Blob store protocol (Strata = client, Hearth = server)** — base path `/v1/blobs`, `Authorization: Bearer <token>`, `X-Strata-Owner: <owner_id>`:
- `POST /v1/blobs:check` body `{ "ids": ["<64hex>", …] }` (≤ 1000) → `{ "missing": [...] }`
- `HEAD /v1/blobs/{id}` → `200|404` · `GET /v1/blobs/{id}` → bytes (`application/octet-stream`)
- `PUT /v1/blobs/{id}` body = opaque bytes (≤ 16 MiB); **idempotent** (`200/201`); `413` too large; `507`/`402` over quota (machine‑readable body); `409` if id exists with different size
- `DELETE /v1/blobs/{id}` → `204`
- `GET /v1/blobs?prefix=&cursor=&limit=` → `{ "ids": [...], "next": "…" }` (used by GC)
- `GET /v1/blobs:usage` → `{ "bytes": N, "count": M }`
- Blobs are **already encrypted by Strata**; the server MAY encrypt again at rest. IDs are opaque; the server MUST namespace by owner and MUST NOT dedupe across owners.

**A.2 Key provider protocol (Strata = client)** — `POST /v1/keys:derive` body `{ "owner_id", "purpose": "owner"|…, "key_version": N|null }` → `{ "key_id": "…", "key_version": N, "key": "<base64 32 bytes>" }` over mTLS/bearer; Strata holds keys in memory only, zeroizes after use, never logs them.

**A.3 Hooks (Strata = client, Hearth = server)** — `POST <hook url>` JSON `{ "event":"pre_start"|"post_stop", "sandbox_id", "owner_id", "name", "username", "attempt", "ts" }` with headers `X-Strata-Signature: sha256=<hmac>`, `X-Strata-Timestamp` (reject if skew > 5 min). `2xx` = success; non‑2xx or timeout (`hook_timeout_s`, default 120) = failure → `pre_start` failure aborts start; `post_stop` failure keeps sandbox warm and retries (exponential, max N) — **eviction never happens before `post_stop` success**.

**A.4 What Hearth gets from Strata** — the full §14 API, plus: Home API for sync (Hearth's sync worker hydrates Home on `pre_start` and flushes on `post_stop`/changes), `usage`/`stats` for dashboards, `events` for state sync, `tunnel`/`terminal` for access, `host` for admin capacity views. Hearth owns: users, plans/entitlements (it passes limits as numbers), Drive integration, quota *policy*, abuse *policy*, UI, SSH gateway, HTTP port routing.

### Appendix B — Commit format & checklists
```
<type>(<scope>): <imperative subject ≤ 72 chars>

<body: WHY, approach, trade-offs, how verified>

Plan-Commit: S0xx
Refs: ADR-000x (optional)
Verified: <exact commands + results, e.g. "make test (212 passed); STRATA_ITEST=1 make itest-runtime (vm) ok">
```
Types: `feat fix docs test chore refactor perf build ci revert spike`. Scopes: `api cli init runtime oci overlay userns cgroup net nft home exec pty ports quota keys crypto blobstore chunker manifest snapshot checkpoint restore gc sched idle stats metrics abuse hooks imagebuild images layers toolchains store config log host jobs events deploy ops security memory repo dev ci adr spike`.

**Session start:** clean tree on the right branch → read memory (§2) → run baseline (`make lint test`; gated tests in VM if relevant) → create session log naming the goal IDs.
**Session end:** all work committed → `PROGRESS/MEMORY/session log` updated → next ID named → if a phase finished: acceptance run, phase report, `--no-ff` merge, tag `phase-NN-done`.
**PR checklist:** plan IDs · tests (+negative security tests) · docs/OpenAPI/config updated · no secrets · no leaks (harness green) · seccomp/caps unchanged or stricter · memory updated.

### Appendix C — Defaults cheat‑sheet
| Setting | Default |
|---|---|
| Base | Ubuntu 24.04 LTS (VERIFY current LTS) |
| Chunk size (min/avg/max) | 256 KiB / 1 MiB / 4 MiB |
| Cipher | XChaCha20‑Poly1305 (AES‑256‑GCM selectable) |
| GC grace | 24 h |
| Checkpoint parallelism | 4 |
| Idle CPU threshold | 2% |
| Memory commit ratio / CPU overcommit | 0.9 (no mem overcommit) / 4× |
| Swap | disabled |
| Blocked egress ports | 25, 465, 587 |
| /tmp | tmpfs, min(25% mem limit, 512 MiB) |
| Hook timeout | 120 s |
| Terminal session grace | 60 s |
| Event ring | 10 000 |
| Stats resolution | 5 s |

### Appendix D — Open questions (log in `QUESTIONS.md`; proceed with the default)
1. Is a privileged CI runner available? *Default: no → gated tests run in the dev VM; CI runs unit/build only.*
2. Which kernel/OS will production use? *Default: Ubuntu 24.04 LTS, kernel ≥ 6.1.*
3. Is gVisor acceptable if userns+overlay uid mapping proves too fragile? *Default: yes, as the alternative driver (ADR‑0001).*
4. Is XFS (or ext4 with project quota) available for the data volume? *Default: yes; soft‑du only for dev.*
5. Which toolchains are mandatory for v0.1? *Default: node‑lts, python‑3.12, go, jdk‑21, rust.*

---
**End of AGENTS.md (Strata).** Start with **S001**. Re‑read §1, §2 and §13 whenever in doubt. Keep memory current — it is how the next session (possibly another agent) continues your work.
