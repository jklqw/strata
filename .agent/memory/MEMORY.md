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
- **Current phase:** Phase S3 Session C (`ADR-0011`, `S037`–`S040`) **COMPLETE**; Session D starts with `S041` (`feat(home): add home directory lifecycle and daemon-mediated Home API`).
- **Completed:** `phase-00-done`, `phase-01-done`, `phase-02-done` (`a04c80b`), `S029` (`0096e2e`), `S030` (`40c3361`), `S031` (`5dfeba9`), `S032` (`0db0766`), `S033` (`4b0b83e`), Step 0 fixes, `S034` (`ceb6679`), `S035` (`a8dbd02`), `S036` (`28bbc61`), `fix(runtime)` (`273f777`), `ADR-0011` (`95a5524`), `S037` (`49f0a99`), `S038` (`673cbe6`), `S039` (`3b9929b`), `S040` (`120b89b`).
- **Next:** `S041` (Home API), `S042` (disk quota & accounting), `S043` (ports discovery & tunnel), `S044`–`S048`.
- **Selected Core Stack (`ADR-0001`..`0011`):**
  - Runtime: **`crun` (`runc`-compatible) + per-sandbox `userns` + idmapped OverlayFS** (`21.7 ms` p50, `10.2 MiB PSS` at `N=20`); `runsc --overlay2=none` optional secondary driver.
  - Networking (`ADR-0011`): **Pure-L3 routed `/32` point-to-point veth** (`strata0` dummy gateway + host DNS forwarder + exclusive `table inet strata` `nftables` + `tc` HTB/ingress policing; no shared L2 broadcast domain).
  - Quotas: **Dual XFS `prjquota` IDs** (`upper+work` shared `proj_sys` to prevent `EXDEV`, `home` on `proj_home`, `ENOSPC` / `9.38 ms` O(1)).
  - Checkpoints: **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + `XChaCha20-Poly1305`** + HKDF per-owner keys (`78 ms` / `0.10%` delta on `1 GiB`).
- **Phase S1–S3C Shipped:** Config, SQLite WAL (6 migrations), `slog`, HTTP/WS API (`0660 SO_PEERCRED` + mTLS + offline `libopenapi` 3.1 validation), SSE ring, `pkg/client` (incl. `Exec` & `DialTerminal`), `strata` CLI, `jobs`, `testharness`, `layers`, `images` (`ubuntu-24.04@1.0.1` + 5 toolchains), `overlay`, `sandbox`, `userns`, `oci`, static `strata-init` PID 1, `cgroup` v2 (`strata.slice`, OOM watcher), `net`+`nft` L3 networking, `exec` (NDJSON/SSE + PID-ns-verified `killExecTree`), `pty` (`--console-socket` `SCM_RIGHTS` WS terminal + `TIOCSWINSZ` + `TIOCGPGRP` signals + `session_grace_s` + `429` caps), and crash-safe `Reconcile`.
- **Host & Dev VM (`strata-dev`, Ubuntu 24.04.5 LTS, kernel `6.8.0-151`):**
  - VM: `4 vCPU`, `8 GiB RAM`, `30 GiB` sparse root, `20 GiB` loopback XFS (`/var/lib/strata` `prjquota` ON); `crun 1.14.1`, `runc 1.3.4`, `runsc 20261123.1`, Go `1.27.4`.
- **Top risks / Blockers:**
  1. `B001`: Non-interactive `sudo` unavailable on Fedora host -> mitigated via `strata-dev` Lima KVM VM.
  2. `B002`: No privileged GitHub Actions runner -> mitigated via `privileged.yml` stub + `make vm-test`.
  3. **S3C Prep:** `net.ipv4.ip_forward` defaults to `0` on VM boot (ensure `stratad`/net mgr enables it or verifies), and set `net.ipv4.ping_group_range="0 2147483647"` per netns so un-capped `/usr/bin/ping` works inside userns.
  4. Host `/home` disk & RAM -> run `fstrim` in VM after integration runs.

