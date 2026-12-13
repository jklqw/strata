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
- **Current branch:** `phase/04-checkpoints` (branched from `main` at `714f9d6` / tag `phase-03-done`). Do NOT merge until Phase S4 completes (`S066`).
- **Current phase:** Phase S4 — Checkpoints & encryption (`S049`–`S066`). Completed `S049`–`S056`; next = **`S057`** (retention & deletion).
- **Completed:** `phase-00-done`, `phase-01-done`, `phase-02-done` (`a04c80b`), `phase-03-done` (`714f9d6`), `S049` (`fb21261`), `S050` (`c584e1b`), `S051` (`a55af9f` + `cd3e217`), `S052` (`a5fca9c`), `S053` (`295976c`), `S054` (`6336076`), `S055` (`8e115e8`), `S056` (`f546e1b`) (2026-12-13).
- **Phase S4A+S4B Shipped (`S049`–`S056`):** `internal/keys` (`KeyProvider`, HKDF-SHA256 `enc`/`id`/`manifest`/`index`, `0600` `LocalProvider`, Appendix A.2 `HTTPProvider` memory-only TTL cache), `internal/crypto` (`STRB v2` per `ADR-0013`, `XChaCha20-Poly1305` + `AES-256-GCM` `2^32` cap, header+owner+chunk AAD, independent vectors), `internal/blobstore` (`BlobStore`, `os.Root` `LocalFS`, Appendix A.1 streaming `HTTPClient`), `internal/chunker` (race-free FastCDC `256K/1M/4M`, `1037.87 MB/s`, bounded `zstd`), `internal/manifest` (`ADR-0014`, streaming `1M`-entry bounded memory, `0009` rollback/fork watermarks), `internal/snapshot` (`openat2` rooted scanner, `0010` `(dev,ino,size,mtime,ctime)` index, freeze/thaw), `internal/checkpoint` (`0011` two-phase resumable checkpoints, lazy KeyProvider in `stratad`, OpenAPI/client/CLI), `internal/restore` (`ADR-0015`, `0012` same-FS `projid=0` staging + `RENAME_EXCHANGE` swap + `Reconcile` + `:restore`).
- **Selected Core Stack (`ADR-0001`..`0013`):**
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
  4. **Phase S4 risks (`S057`+):** retention/GC must honor active `restore_runs`/`checkpoint_runs` & BlobStore grace periods; `stratad` lazy KeyProvider assumes local `master.key` / Hearth endpoint becomes available before checkpoint/restore calls.

