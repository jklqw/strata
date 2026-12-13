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
- **Current phase:** Phase S3 (`S029`–`S048`) **COMPLETE & §20 ACCEPTANCE PASSED** (2026-12-13 on PikaOS 4 host + `strata-dev` VM; [`docs/phase-reports/phase-03.md`](../../docs/phase-reports/phase-03.md)). Awaiting user commit/merge confirmation (`phase/03-runtime` -> `main --no-ff`).
- **Completed:** `phase-00-done`, `phase-01-done`, `phase-02-done` (`a04c80b`), `S029`–`S048` (`e018086`), `5eeb7e4` (`pty_test.go`), plus Go `1.27.5` bump & Phase S3 acceptance fixes (`opMu` reconcile fix, XFS `inodegc` settle, `toolchainHTTPClient` 30m timeout).
- **Next:** User commits pending changes and confirms `--no-ff` merge of `phase/03-runtime` -> `main`, then branch `phase/04-checkpoints` starting at `S049`.
- **Selected Core Stack (`ADR-0001`..`0012`):**
  - Runtime: **`crun` (`runc`-compatible) + per-sandbox `userns` + idmapped OverlayFS** (`21.7 ms` p50, `10.2 MiB PSS` at `N=20`); `runsc --overlay2=none` optional secondary driver.
  - Networking (`ADR-0011`): **Pure-L3 routed `/32` point-to-point veth** (`strata0` dummy gateway + host DNS forwarder + exclusive `table inet strata` `nftables` + `tc` HTB/ingress policing; no shared L2 broadcast domain).
  - Quotas (`ADR-0004`, `ADR-0012`): **Dual XFS `prjquota` IDs** (`upper+work` shared `proj_sys`, `home` on `proj_home`, dynamic elastic ceiling rebalancing + `80`/`95`/`100%` SSE thresholds + `soft-du` dev-only fallback).
  - Checkpoints: **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + `XChaCha20-Poly1305`** + HKDF per-owner keys (`78 ms` / `0.10%` delta on `1 GiB`).
- **Phase S1–S3D Shipped:** Config, SQLite WAL (8 migrations incl. `exec_audit`), `slog`, HTTP/WS/SSE API (`0660 SO_PEERCRED` + mTLS + offline `libopenapi` 3.1 validation), `pkg/client`, `strata` CLI (`image`, `create`/`ls`/`inspect`/`start`/`stop`/`restart`/`pause`/`resume`/`shell`/`exec`/`ports`/`logs`/`rm`), `jobs`, `testharness`, `layers`, `images`, `overlay`, `sandbox`, `userns`, `oci`, `strata-init`, `cgroup` v2, `net`+`nft` L3, `exec`, `pty`, `home` (`openat2` API + inotify SSE), `quota` (`xfs-prjquota`), `ports` (`/proc/<pid>/net/tcp*` + WS TCP tunnel), `logs` (rotating redacted console capture + `exec_audit`), and `Reconcile`.
- **Host & Dev VM (verified 2026-12-13):** PikaOS 4 (`7.3.8-pikaos` `x86_64`), Go `1.27.5`, `golangci-lint 2.15.0`, `gitleaks 8.30.1`, `govulncheck v1.10.0`, `limactl 2.3.0`; `strata-dev` Ubuntu 24.04.5 (`6.8.0-147-generic`, 4 vCPU, 8 GiB RAM, 20 GiB XFS `prjquota`, `crun 1.14.1`, `runc 1.3.4`, `runsc 20261207.4`).
- **Top risks / Blockers:**
  1. `B001`: Non-interactive `sudo` unavailable on host -> mitigated via `strata-dev` Lima KVM VM.
  2. `B002`: No privileged GitHub Actions runner -> mitigated via `privileged.yml` stub + `make vm-test`.
  3. `B004`: `crun exec: error loading config.json` cold-VM-boot flake is **MITIGATED** (`273f777`), root cause NOT proven; passed 3/3 cold-boot rounds on 2026-12-13.
  4. **Phase S4 risks:** `fastcdc-go v0.2.0` mutates package-global `table` in `NewChunker` (`S052` needs concurrency-safe CDC); kernel-created OverlayFS `0/0` whiteouts carry host `uid=0:0` (`S053`/`S054`/`S056` must normalize IDs and handle whiteouts explicitly).

