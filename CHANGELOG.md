# Changelog

All notable changes to Strata are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Bootstrapped repository layout, Go module (`go1.27.4`), Makefile targets, linter configuration, git commit hooks, and README skeleton (`S001`–`S002`).
- Added GitHub Actions CI workflows (`lint`, `unit`, cross-platform `build` matrix, `govulncheck`, `gitleaks`, `openapi-lint` stub, and manual/nightly privileged stub) (`S003`).
- Added Ubuntu 24.04 dev VM definition (`deploy/vm/lima.yaml`, `deploy/vm/Vagrantfile`, `deploy/vm/provision.sh`, `scripts/vm.sh`, `docs/dev-vm.md`) with cgroup v2, XFS `prjquota` loopback volume, `crun`/`runc`/`runsc`, and Go `1.27.4` (`S004`).
