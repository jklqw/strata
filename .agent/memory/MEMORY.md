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
- **Current branch:** `phase/02-images` (branched from `main` at `299c003` / tag `phase-01-done`).
- **Current phase:** Phase S2 — Images & layers (`S021`–`S028`) **COMPLETE** (awaiting merge confirmation before `phase/03-runtime`).
- **Completed:** Phase S0 (`phase-00-done`), Phase S1 (`S012`–`S020`, merged `299c003`, tagged `phase-01-done`), HK1 (`7f558d6`), HK2 (`d1b5e33`), `S021` (`e41637e`), `S022` (`ba204b4`), `S023` (`447f18c`), `S024` (`3f94a8e`), `S025` (`f529043`), `S026` (`03b7f91`), `S027` (`ac8b551`), `S028` (`865e65c`), VM resilience fixes (`f43690e`, `a8843ed`, `22a98e7`), `docs/phase-reports/phase-02.md`.
- **Next:** Merge `phase/02-images` -> `main` upon user confirmation, then start `S029` (`phase/03-runtime`).
- **Selected Core Stack (`ADR-0001`..`0010`):**
  - Runtime: **`crun` (`runc`-compatible) + per-sandbox `userns` + idmapped OverlayFS** (`21.7 ms` p50, `10.2 MiB PSS` at `N=20`); `runsc --overlay2=none` optional secondary driver.
  - Quotas: **Dual XFS `prjquota` IDs** (`upper+work` shared `proj_sys` to prevent `EXDEV`, `home` on `proj_home`, `ENOSPC` / `9.38 ms` O(1)).
  - Checkpoints: **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + `XChaCha20-Poly1305`** + HKDF per-owner keys (`78 ms` / `0.10%` delta on `1 GiB`).
- **Phase S1–S2 Shipped:** Config (`yaml/v3`), SQLite (`modernc.org/sqlite` WAL), `slog`, HTTP API (`0660 SO_PEERCRED` + mTLS + offline `libopenapi` 3.1 validation), SSE ring, `pkg/client`, `strata` CLI (`image` + `doctor`), `jobs`, `testharness`, `layers` (`strata-layer-tree-v1` + `MountVerifier` / `VerifyFast` + explicit GC), `images` registry, resumable `imagebuild` (`ubuntu-24.04@1.0.0` 25 §8 pkgs + `setcap -r ping` + `strata-init` placeholder + 5 non-apt toolchains `go`/`node-lts`/`python-3.12`/`jdk-21`/`rust`).
- **Host & Dev VM (`strata-dev`, Ubuntu 24.04.5 LTS, kernel `6.8.0-151`):**
  - VM: `4 vCPU`, `8 GiB RAM` (`7936 MiB`), `30 GiB` sparse root, `20 GiB` loopback XFS (`/var/lib/strata` `prjquota` ON); `crun 1.14.1`, `runc 1.3.4`, `runsc 20261123.1`, Go `1.27.4`.
- **How to run:** `make hooks && make lint test build && make vuln secrets` (host); `make vm-up && make vm-test` (VM).
- **Top risks / Blockers:**
  1. `B001`: Non-interactive `sudo` unavailable on Fedora host -> mitigated via `strata-dev` Lima KVM VM.
  2. `B002`: No privileged GitHub Actions runner -> mitigated via `privileged.yml` stub + `make vm-test`.
  3. Host `/home` disk space -> keep `fstrim` running after VM XFS spikes and image builds.

