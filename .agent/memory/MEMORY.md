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
- **Current branch:** `phase/01-foundation` (Phase S1 `S012`–`S020` complete, awaiting user confirmation to merge `--no-ff` to `main`).
- **Current phase:** Phase S1 — Foundation (`S012`–`S020` complete); next phase S2 (`S021`–`S028`) on `phase/02-images` after merge.
- **Completed:** Phase S0 (`S001`–`S011`, merged `76f7e7b`, tagged `phase-00-done`); Phase S1 (`S012`–`S020`, `0d9d5ec` test helper, [`phase-01.md`](../../docs/phase-reports/phase-01.md)).
- **Next:** User confirmation -> merge `phase/01-foundation` to `main` (`--no-ff`), tag `phase-01-done`, create `phase/02-images`, then start **S021**.
- **Selected Core Stack (`ADR-0001`..`0010`):**
  - Runtime: **`crun` (`runc`-compatible) + per-sandbox `userns` + idmapped OverlayFS** (`21.7 ms` p50, `10.2 MiB PSS` at `N=20`); `runsc --overlay2=none` optional secondary driver.
  - Quotas: **Dual XFS `prjquota` IDs** (`upper+work` shared `proj_sys` to prevent `EXDEV`, `home` on `proj_home`, `ENOSPC` / `9.38 ms` O(1)).
  - Checkpoints: **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + `XChaCha20-Poly1305`** + HKDF per-owner keys (`78 ms` / `0.10%` delta on `1 GiB`).
- **Phase S1 Foundation:** Config (`yaml/v3`), pure-Go SQLite (`modernc.org/sqlite` WAL, 11 tables), structured `slog` with secret redaction, HTTP API (`SO_PEERCRED` + mTLS + size caps), SSE ring (`Last-Event-ID`), `pkg/client` + `strata` CLI (`darwin`/`windows`/`linux`), `strata doctor` (XFS dual-projid/idmap/AppArmor/cgroupv2), crash-resumable `jobs`, `testharness` leak detector.
- **Host & Dev VM (`strata-dev`, Ubuntu 24.04.5 LTS, kernel `6.8.0-147`):**
  - VM: `4 vCPU`, `8 GiB RAM` (`7936 MiB`), `30 GiB` sparse root, `20 GiB` loopback XFS (`/var/lib/strata` `prjquota` ON); `crun 1.14.1`, `runc 1.3.4`, `runsc 20261123.1`, Go `1.27.4`.
- **How to run:** `make hooks && make lint test build && make vuln secrets` (host); `make vm-up && make vm-test` (VM).
- **Top risks / Blockers:**
  1. `B001`: Non-interactive `sudo` unavailable on Fedora host -> mitigated via `strata-dev` Lima KVM VM.
  2. `B002`: No privileged GitHub Actions runner -> mitigated via `privileged.yml` stub + `make vm-test`.
  3. `B003`: Offline npm registry (`registry.npmjs.org` timeout) -> `@redocly/cli` deferred; OpenAPI YAML validated locally.
  4. Host `/home` disk space -> keep `fstrim` running after VM XFS spikes.
