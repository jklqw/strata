# Blockers

Active blockers, workarounds/defaults chosen, and follow-up needed.

## B001 — Non-interactive root (`sudo`) unavailable on host
- **Observed:** 2026-11-27 (`sudo -n true` -> `sudo: a password is required`).
- **Impact:** Host-level privileged operations (e.g. `dnf install`, kernel-root `mount`, `nft`, `tc`, host XFS setup) cannot run unattended on the Fedora host directly.
- **Chosen default / mitigation:**
  - Install Go toolchain and dev linters/scanners user-locally (`~/.local/go`, `~/.local/bin`) if needed.
  - Use `/dev/kvm` (`crw-rw-rw-`) + QEMU/Lima/rootless virtualization for the Ubuntu 24.04 dev VM (`S004`) and privileged spike/integration tests.

## B002 — No privileged CI runner configured
- **Observed:** 2026-11-27 (`S003`, `AGENTS.md` §17 / Appendix D Q1).
- **Impact:** GitHub Actions hosted runners cannot execute privileged root/XFS/cgroup/netns integration tests directly without nested-virt/self-hosted setup.
- **Chosen default / mitigation:** Added `.github/workflows/privileged.yml` as a manual/nightly stub gated by `RUNNER_PRIVILEGED=true`; gated integration tests (`STRATA_ITEST=1`) run locally inside the dev VM via `make vm-test`.

## B003 — Offline npm registry blocks npx @redocly/cli OpenAPI lint
- **Observed:** 2026-11-27 (`S015`, `S019`): `npx @redocly/cli lint api/openapi.yaml` timed out connecting to `registry.npmjs.org`.
- **Impact:** Local external Redocly schema linting cannot run while offline.
- **Chosen default / mitigation:** Validate `api/openapi.yaml` syntax and OpenAPI 3.1 top-level keys/paths/components locally with Python `yaml.safe_load` and document the limitation until CI/networked Redocly runs.

