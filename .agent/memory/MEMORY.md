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

## State of the World (≤ 80 lines)
- **Repository:** `strata` (greenfield Go single-host sandbox engine).
- **Current branch:** `phase/00-spike` (created from `main` / `744341a`).
- **Current phase:** Phase S0 — Discovery & spike (`S001`–`S011`).
- **Completed:** `S001` (memory system bootstrapped + `docs/program/AGENTS.md`).
- **Next:** `S002` (Go module, repo layout, Makefile, tooling, README skeleton).
- **Host environment (observed 2026-11-27):**
  - OS: Fedora Linux 43 (Workstation Edition), kernel `7.2.11-100.fc43.x86_64`.
  - Virtualization: `/dev/kvm` accessible (`crw-rw-rw-`), `qemu-system-x86_64` installed.
  - Runtimes present: `crun`, `runc`, `podman`, `docker`; `runsc` not installed yet.
  - Networking tools: `nft`, `tc` present.
  - Dev tools missing in PATH initially: `go`, `golangci-lint`, `govulncheck`, `gitleaks`, `limactl`, `vagrant`.
  - Privileges: `sudo` requires a password (non-interactive root unavailable on host).
- **How to run:** Will be defined in `Makefile` (`make lint test build`) in `S002`.
- **Top risks:**
  1. Non-interactive `sudo` is unavailable on host, so root/privileged spikes (`S006`–`S009`) and `S004` dev VM must rely on rootless/KVM QEMU VM or user-space tooling.
  2. `limactl`/`vagrant` not preinstalled; dev VM (`S004`) may need user-local Lima or direct QEMU/KVM + cloud-init harness.
  3. Go toolchain and linters need user-local installation (`~/.local/go`, `~/.local/bin`) if system packages cannot be installed without sudo.
