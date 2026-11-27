# Phase S0 Report — Discovery & Spike (`phase/00-spike`)

> **Date:** 2026-11-27
> **Plan IDs:** `S001`–`S011` (plus 2 `fix(dev)` dev-VM hardening commits)
> **Status:** Complete (awaiting human review before merging `--no-ff` to `main`)

## What Shipped

- **Repository, Tooling & CI (`S001`–`S003`):** Bootstrapped `.agent/memory/*`, Go `1.27.4` module & §6.2 directory layout, `Makefile`, `.golangci.yml` v2, `.githooks/` (`pre-commit`, `commit-msg` enforcing `Plan-Commit` + 72-char Conventional Commits), and GitHub Actions workflows (`lint`, `unit`, cross-platform `build`, `govulncheck`, `gitleaks`, `openapi-lint` stub, gated `privileged.yml` stub).
- **Dev VM & Host Baseline (`S004`–`S005` + `fix(dev)`):** Provisioned Ubuntu 24.04.5 LTS KVM dev VM (`strata-dev`: 4 vCPU, 8 GiB RAM, 30 GiB root, 20 GiB loopback XFS with `prjquota`, `crun 1.14.1`, `runc 1.3.4`, `runsc 20261123.1`, Go `1.27.4`) with pinned versions and SHA-256 checksum verification (`scripts/install-dev-tools.sh`, `deploy/vm/provision.sh`, `docs/dev-vm.md`); recorded Fedora 43 + Ubuntu 24.04 baseline in [`docs/spike/host-probe.md`](../spike/host-probe.md).
- **Spikes & Empirical Measurements (`S006`–`S010`):**
  - `S006` ([`docs/spike/overlay.md`](../spike/overlay.md)): Proved O(1) disk & page-cache sharing (`+2.4 MiB` `Cached`, `+0 MiB` XFS across `N=1->20`, `10.2 MiB PSS`) vs `6.49 GiB` / `+3,130 MiB` full copies on real `153 MiB` `mmdebstrap` Ubuntu 24.04.
  - `S007` ([`docs/spike/runtime-a.md`](../spike/runtime-a.md)): Proved `crun` + per-sandbox `userns` + idmapped OverlayFS lower (`21.7 ms` p50 / `23.2 ms` p95 warm start), full `apt`/`useradd`/`sudo`/`curl`/overlay primitives, `ping` double-failure root cause & fix (`setcap -r` + `ping_group_range`), and host `upper/` ownership rules (`+uid_base` vs `0:0` whiteouts).
  - `S008` ([`docs/spike/runtime-b.md`](../spike/runtime-b.md)): Evaluated `runsc release-20261123.1` (`--overlay2=none`, `54.1 ms` p50 / `58.9 ms` p95, `1.00x` CPU, shared host lower cache, `14.5 MiB PSS`); identified default `--overlay2=root:self` hazard, `null-netns` mount leak, and `alice sudo` incompatibility.
  - `S009` ([`docs/spike/quota.md`](../spike/quota.md)): Proved dual XFS `prjquota` IDs (`upper+work` `#30001` vs `home` `#30002`) isolate `ENOSPC` (`errno 28`) across `/` and `/home`, discovered `work`/`upper` mismatched-projid `EXDEV` (`Read-only file system`), and measured `9.38 ms` O(1) `xfs_quota` vs `58.82 ms` `du`.
  - `S010` ([`docs/spike/checkpoint.md`](../spike/checkpoint.md)): Built Go prototype (`FastCDC 256K/1M/4M` + `zstd` + `XChaCha20-Poly1305` + `HKDF-SHA256`), passed full feature round-trip (`0/0` whiteouts, `trusted.overlay.opaque`, UTF-8 xattrs, hardlinks, symlinks, `64 MiB` sparse at `8,192 B` alloc) and `1 GiB` incremental delta (`78 ms`, `1.03 MiB` = `0.10%` of tree, `3` new blobs vs `21.2 s` / `872.5 MiB` full).
- **Decisions & Report (`S011`):** Recorded [`docs/spike/report.md`](../spike/report.md) and finalized [`ADR-0001`..`ADR-0010`](../adr/README.md) with explicit `S0xx` scope amendments.

## Deferred / Open Issues

- `B001`: Host Fedora workstation lacks passwordless `sudo`; privileged operations & integration tests execute in `strata-dev` VM via `./scripts/vm.sh` / `make vm-test`.
- `B002`: No privileged GitHub Actions runner configured (`privileged.yml` remains manual/nightly stub).
- Implementation deferred cleanly to Phase S1–S6 per §19, incorporating all spike scope amendments documented in `docs/spike/report.md` §4 (`S018`, `S023`, `S025`, `S029`, `S030`, `S031`, `S032`, `S033`, `S037`, `S042`, `S052`, `S053`, `S054`, `S056`, `S069`).

## Quick Demo / Verification Commands

```bash
make lint test build
make vuln secrets
./scripts/vm.sh exec sudo ./scripts/probe-host.sh /var/lib/strata
make vm-test
```
