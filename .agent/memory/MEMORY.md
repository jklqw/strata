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
- **Current branch:** `phase/00-spike` (created from `main` / `744341a`; **Phase S0 complete, awaiting review before merge**).
- **Current phase:** Phase S0 — Discovery & spike (`S001`–`S011` complete) -> Next: Phase S1 (`S012`).
- **Completed:** `S001` (`9f372af`), `S002` (`90103ce`), `S003` (`00a1367`), `S004` (`0e0a69b`), `S005` (`57dee3b`), `fix(dev)` x2 (`S004`), `S006` (`58af60c`), `S007` (`cb95025`), `S008` (`f794aa2`), `S009` (`5ec0687`), `S010` (`edca93b`), `fix(deps)` (`dfcd3fd`), `S011` (finalized `ADR-0001`..`0010` & `docs/spike/report.md`).
- **Next:** Merge `phase/00-spike` to `main` (human gate) and begin **S012** (`feat(config): add config loader with validation and defaults`) on `phase/01-foundation`.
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
