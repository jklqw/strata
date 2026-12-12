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
- **Current phase:** Phase S3 (`S029`–`S048` committed; `S046`–`S048` unverified after host OS reinstall onto PikaOS 4). Remaining for Phase S3: rebuild toolchain/VM, re-verify `S046`–`S048`, and complete §20 Phase S3 acceptance (`docs/phase-reports/phase-03.md`). Do NOT merge/push/tag without explicit confirmation.
- **Completed:** `phase-00-done`, `phase-01-done`, `phase-02-done` (`a04c80b`), `S029`–`S045` (`5818416`), `5e10aac`, `S046` (`1f1d1e8`), `S047` (`b061798`), `S048` (`e018086`).
- **Next:** Rebuild host tools + Lima VM (`strata-dev`) on PikaOS 4 `x86_64`, rebuild `ubuntu-24.04@1.0.1` + toolchain layers, re-verify host gate + VM `STRATA_ITEST=1` + demos, then run Phase S3 §20 acceptance & `docs/phase-reports/phase-03.md`.
- **Selected Core Stack (`ADR-0001`..`0012`):**
  - Runtime: **`crun` (`runc`-compatible) + per-sandbox `userns` + idmapped OverlayFS** (`21.7 ms` p50, `10.2 MiB PSS` at `N=20`); `runsc --overlay2=none` optional secondary driver.
  - Networking (`ADR-0011`): **Pure-L3 routed `/32` point-to-point veth** (`strata0` dummy gateway + host DNS forwarder + exclusive `table inet strata` `nftables` + `tc` HTB/ingress policing; no shared L2 broadcast domain).
  - Quotas (`ADR-0004`, `ADR-0012`): **Dual XFS `prjquota` IDs** (`upper+work` shared `proj_sys`, `home` on `proj_home`, dynamic elastic ceiling rebalancing + `80`/`95`/`100%` SSE thresholds + `soft-du` dev-only fallback).
  - Checkpoints: **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + `XChaCha20-Poly1305`** + HKDF per-owner keys (`78 ms` / `0.10%` delta on `1 GiB`).
- **Phase S1–S3D Shipped:** Config, SQLite WAL (8 migrations incl. `exec_audit`), `slog`, HTTP/WS/SSE API (`0660 SO_PEERCRED` + mTLS + offline `libopenapi` 3.1 validation), `pkg/client`, `strata` CLI (`image`, `create`/`ls`/`inspect`/`start`/`stop`/`restart`/`pause`/`resume`/`shell`/`exec`/`ports`/`logs`/`rm`), `jobs`, `testharness`, `layers`, `images`, `overlay`, `sandbox`, `userns`, `oci`, `strata-init`, `cgroup` v2, `net`+`nft` L3, `exec`, `pty`, `home` (`openat2` API + inotify SSE), `quota` (`xfs-prjquota`), `ports` (`/proc/<pid>/net/tcp*` + WS TCP tunnel), `logs` (rotating redacted console capture + `exec_audit`), and `Reconcile`.
- **New Host Environment (2026-12-12):** PikaOS 4 (`ID_LIKE=debian`, `sid`), kernel `7.3.8-pikaos` `x86_64` (OS reinstalled; host tools and `strata-dev` VM need rebuild).
- **Top risks / Blockers:**
  1. `B001`: Non-interactive `sudo` / host VM setup -> mitigated via `strata-dev` Lima KVM VM.
  2. `B002`: No privileged GitHub Actions runner -> mitigated via `privileged.yml` stub + `make vm-test`.
  3. `B004`: `crun exec: error loading config.json` cold-VM-boot flake is **MITIGATED** (`273f777`), root cause NOT proven; re-hunt in Phase S3 acceptance.
  4. Host `/home` disk & RAM -> run `fstrim` in VM after integration runs.

