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
- **Completed:** `S001` (`9f372af`), `S002` (`90103ce`), `S003` (`00a1367`), `S004` (Lima/Vagrant Ubuntu 24.04 dev VM `strata-dev` with XFS `prjquota`, cgroup v2, `crun`/`runc`/`runsc`, Go `1.27.4`).
- **Next:** `S005` (`scripts/probe-host.sh` + baseline report `docs/spike/host-probe.md`).
- **Host environment (observed 2026-11-27):**
  - OS: Fedora Linux 43 (Workstation Edition), kernel `7.2.11-100.fc43.x86_64`.
  - Virtualization: `/dev/kvm` accessible (`crw-rw-rw-`), `qemu-system-x86_64` installed; `limactl v2.3.0` installed user-locally (`strata-dev` running).
  - Runtimes present: host `crun`, `runc`, `podman`, `docker`; VM `crun 1.14.1`, `runc 1.3.4`, `runsc release-20261123.1`.
  - Networking tools: `nft`, `tc` present on host and VM.
  - User-local Go tooling installed in `~/.local/bin`: `go1.27.4`, `golangci-lint 2.15.0`, `govulncheck v1.10.0`, `gitleaks 8.30.1`.
  - Privileges: `sudo` requires a password on host; VM has passwordless `sudo` for root/privileged work.
- **How to run:** `make hooks && make lint test build` (host); `make vm-up && ./scripts/vm.sh exec <cmd>` (VM).
- **Top risks:**
  1. Non-interactive `sudo` is unavailable on host, so root/privileged spikes (`S006`–`S009`) and `S004` dev VM must rely on rootless/KVM QEMU VM or user-space tooling.
  2. `limactl`/`vagrant` not preinstalled; dev VM (`S004`) may need user-local Lima or direct QEMU/KVM + cloud-init harness.
  3. Go toolchain and linters need user-local installation (`~/.local/go`, `~/.local/bin`) if system packages cannot be installed without sudo.
