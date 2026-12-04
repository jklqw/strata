# Strata Agent Memory Index

## Memory Files
- [PROGRESS.md](PROGRESS.md) — Commit plan checklist (`S001`–`S089`)
- [DECISIONS.md](DECISIONS.md) — Append-only decision log + ADR links
- [CONTEXT.md](CONTEXT.md) — Verified host/tool/kernel facts
- [BLOCKERS.md](BLOCKERS.md) — Open blockers and chosen defaults
- [QUESTIONS.md](QUESTIONS.md) — Batched open questions for human review
- [COMMANDS.md](COMMANDS.md) — Verified copy-paste commands
- [PATTERNS.md](PATTERNS.md) — Code, error, logging, and test conventions
- `sessions/` — Per-session write-ahead & summary logs

## State of the World (<= 80 lines)
- **Repository:** `strata` (greenfield Go single-host sandbox engine).
- **Current branch:** `phase/03-runtime` (branched from `main` at `a04c80b` / tag `phase-02-done`). Do NOT merge until Phase S3 completes (`S048`).
- **Current phase:** Phase S3 Session D (`S041`–`S045` + `ADR-0012`) **COMPLETE**; Session E starts with `S046` (`test(runtime): add lifecycle, persistence, isolation and limits integration suite`).
- **Completed:** `phase-00-done`, `phase-01-done`, `phase-02-done` (`a04c80b`), `S029`–`S036`, `fix(runtime)` (`273f777`), `ADR-0011` (`95a5524`), `S037` (`49f0a99`), `S038` (`673cbe6`), `S039` (`3b9929b`), `S040` (`120b89b`), `da67592` (housekeeping), `S041` (`4109ea9`), `ADR-0012` (`bf9178a`), `S042` (`418b481`), `S043` (`90b63a2`), `S044` (`c970eb4`), `S045` (`5818416`).
- **Next:** `S046` (comprehensive runtime/lifecycle/persistence/isolation/limits suite), `S047` (container escape & security suite), `S048` (runtime & security docs + Phase S3 report/merge gate).
- **Selected Core Stack (`ADR-0001`..`0012`):**
  - Runtime: **`crun` (`runc`-compatible) + per-sandbox `userns` + idmapped OverlayFS** (`21.7 ms` p50, `10.2 MiB PSS` at `N=20`); `runsc --overlay2=none` optional secondary driver.
  - Networking (`ADR-0011`): **Pure-L3 routed `/32` point-to-point veth** (`strata0` dummy gateway + host DNS forwarder + exclusive `table inet strata` `nftables` + `tc` HTB/ingress policing; no shared L2 broadcast domain).
  - Quotas (`ADR-0004`, `ADR-0012`): **Dual XFS `prjquota` IDs** (`upper+work` shared `proj_sys`, `home` on `proj_home`, dynamic elastic ceiling rebalancing + `80`/`95`/`100%` SSE thresholds + `soft-du` dev-only fallback).
  - Checkpoints: **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + `XChaCha20-Poly1305`** + HKDF per-owner keys (`78 ms` / `0.10%` delta on `1 GiB`).
- **Phase S1–S3D Shipped:** Config, SQLite WAL (8 migrations incl. `exec_audit`), `slog`, HTTP/WS/SSE API (`0660 SO_PEERCRED` + mTLS + offline `libopenapi` 3.1 validation), `pkg/client`, `strata` CLI (`image`, `create`/`ls`/`inspect`/`start`/`stop`/`restart`/`pause`/`resume`/`shell`/`exec`/`ports`/`logs`/`rm`), `jobs`, `testharness`, `layers`, `images`, `overlay`, `sandbox`, `userns`, `oci`, `strata-init`, `cgroup` v2, `net`+`nft` L3, `exec`, `pty`, `home` (`openat2` API + inotify SSE), `quota` (`xfs-prjquota`), `ports` (`/proc/<pid>/net/tcp*` + WS TCP tunnel), `logs` (rotating redacted console capture + `exec_audit`), and `Reconcile`.
- **Host & Dev VM (`strata-dev`, Ubuntu 24.04.5 LTS, kernel `6.8.0-151`):**
  - VM: `4 vCPU`, `8 GiB RAM`, `30 GiB` sparse root, `20 GiB` loopback XFS (`/var/lib/strata` `prjquota` ON); `crun 1.14.1`, `runc 1.3.4`, `runsc 20261123.1`, Go `1.27.4`.
- **Top risks / Blockers:**
  1. `B001`: Non-interactive `sudo` unavailable on Fedora host -> mitigated via `strata-dev` Lima KVM VM.
  2. `B002`: No privileged GitHub Actions runner -> mitigated via `privileged.yml` stub + `make vm-test`.
  3. **S3C Prep:** `net.ipv4.ip_forward` defaults to `0` on VM boot (ensure `stratad`/net mgr enables it or verifies), and set `net.ipv4.ping_group_range="0 2147483647"` per netns so un-capped `/usr/bin/ping` works inside userns.
  4. Host `/home` disk & RAM -> run `fstrim` in VM after integration runs.

