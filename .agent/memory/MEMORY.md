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
- **Current branch:** `phase/01-foundation` (branched from `main` at `76f7e7b` / tag `phase-00-done`).
- **Current phase:** Phase S1 — Foundation (`S012`–`S020`); Phase S0 (`S001`–`S011`) merged & tagged `phase-00-done`.
- **Completed:** Phase S0 (`S001`–`S011`, `fix(dev)` x2, `fix(deps)` `dfcd3fd`, `d8e5f78` raw transcripts, merged `76f7e7b`, tagged `phase-00-done`).
- **Next:** **S012** (`feat(config): add config loader with validation and defaults`) on `phase/01-foundation`.
- **Selected Core Stack (`ADR-0001`..`0010`):**
  - Runtime: **`crun` (`runc`-compatible) + per-sandbox `userns` + idmapped OverlayFS** (`21.7 ms` p50, `10.2 MiB PSS` at `N=20`); `runsc --overlay2=none` optional secondary driver.
  - Quotas: **Dual XFS `prjquota` IDs** (`upper+work` shared `proj_sys` to prevent `EXDEV`, `home` on `proj_home`, `ENOSPC` / `9.38 ms` O(1)).
  - Checkpoints: **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + `XChaCha20-Poly1305`** + HKDF per-owner keys (`78 ms` / `0.10%` delta on `1 GiB`).
- **Host & Dev VM (`strata-dev`, Ubuntu 24.04.5 LTS, kernel `6.8.0-147`):**
  - VM: `4 vCPU`, `8 GiB RAM` (`7936 MiB`), `30 GiB` sparse root, `20 GiB` loopback XFS (`/var/lib/strata` `prjquota` ON).
  - Runtimes in VM: `crun 1.14.1`, `runc 1.3.4`, `runsc release-20261123.1`, Go `1.27.4` (all SHA-256 verified).
- **How to run:** `make hooks && make lint test build` (host); `make vm-up && make vm-test` (VM).
- **Top risks / Blockers:**
  1. `B001`: Non-interactive `sudo` unavailable on Fedora host -> mitigated via `strata-dev` Lima KVM VM.
  2. `B002`: No privileged GitHub Actions runner -> mitigated via `privileged.yml` stub + `make vm-test`.
  3. Host `/home` disk space (~8+ GiB free) -> keep `fstrim` running after VM XFS spikes.
