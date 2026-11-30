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
- **Current branch:** `phase/03-runtime` (branched from `main` at `a04c80b` / tag `phase-02-done`). Do NOT merge until Phase S3 completes.
- **Current phase:** Phase S3 Session A (`S029`–`S033`) **COMPLETE**; Session B starts with `S034` (`strata-init`).
- **Completed:** `phase-00-done`, `phase-01-done`, `phase-02-done` (`a04c80b`), `S029` (`0096e2e`), `S030` (`40c3361`), `S031` (`5dfeba9`), `S032` (`0db0766`), `S033` (`4b0b83e`).
- **Next:** `S034` (`cmd/strata-init` real PID 1), `S035` (cgroups v2), `S036` (lifecycle + reconcile).
- **Selected Core Stack (`ADR-0001`..`0010`):**
  - Runtime: **`crun` (`runc`-compatible) + per-sandbox `userns` + idmapped OverlayFS** (`21.7 ms` p50, `10.2 MiB PSS` at `N=20`); `runsc --overlay2=none` optional secondary driver.
  - Quotas: **Dual XFS `prjquota` IDs** (`upper+work` shared `proj_sys` to prevent `EXDEV`, `home` on `proj_home`, `ENOSPC` / `9.38 ms` O(1)).
  - Checkpoints: **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + `XChaCha20-Poly1305`** + HKDF per-owner keys (`78 ms` / `0.10%` delta on `1 GiB`).
- **Phase S1–S3A Shipped:** Config, SQLite WAL (4 migrations: core + `sandbox_mounts` + `subid_allocations` + `runtime_containers`), `slog`, HTTP API (`0660 SO_PEERCRED` + mTLS + offline `libopenapi` 3.1 validation), SSE ring, `pkg/client`, `strata` CLI (`image` + `doctor`), `jobs`, `testharness`, `layers` (`MountVerifier`), `images` registry, `imagebuild`, `overlay` (idmapped lowers + 4095B option limit + no-shell guard), `sandbox` (CRUD + §9.1 validation + `0711`/`0700` layout), `userns` (65,536-ID pool + `/proc/<pid>/{uid,gid}_map`), `oci` (`deploy/seccomp.json` + §9.4 caps + `config.json`), `runtime` (`crun`/`runc` driver + rollback `Controller` + `:start`/`:stop` + `scripts/demo-s3a.sh`).
- **Host & Dev VM (`strata-dev`, Ubuntu 24.04.5 LTS, kernel `6.8.0-151`):**
  - VM: `4 vCPU`, `8 GiB RAM`, `30 GiB` sparse root, `20 GiB` loopback XFS (`/var/lib/strata` `prjquota` ON); `crun 1.14.1`, `runc 1.3.4`, `runsc 20261123.1`, Go `1.27.4`.
- **Top risks / Blockers:**
  1. `B001`: Non-interactive `sudo` unavailable on Fedora host -> mitigated via `strata-dev` Lima KVM VM.
  2. `B002`: No privileged GitHub Actions runner -> mitigated via `privileged.yml` stub + `make vm-test`.
  3. **S3B Flag:** `images/base/ubuntu-24.04.yaml` uses `variant: minbase` without explicit `apt` package (has `dpkg`, no `/usr/bin/apt-get`); add `apt` to base recipe before S046 `apt install` persistence test.
  4. Host `/home` disk & RAM (VM uses 8 GiB -> host swap slows cold `golangci-lint`); run `fstrim` in VM after integration runs.

