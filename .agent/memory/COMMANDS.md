# Verified Commands

All commands here were executed and verified on the noted date.

- `git branch main HEAD && git checkout -b phase/00-spike main` — created `main` and switched to `phase/00-spike` (*verified on 2026-11-27*).
- `curl -s https://go.dev/VERSION?m=text` — returned `go1.27.4` (*verified on 2026-11-27*).
- `golangci-lint config verify` — verified `.golangci.yml` v2 schema (*verified on 2026-11-27*).
- `make hooks && make lint test build` — 0 lint issues, `go vet`, `go test -race ./...`, and built `bin/{stratad,strata,strata-init}` (*verified on 2026-11-27*).
- `make vuln secrets` — `govulncheck ./...` (0 vulnerabilities) and `gitleaks git --no-banner` (0 leaks) (*verified on 2026-11-27*).
- `uvx yamllint -c .yamllint.yml .github/workflows .yamllint.yml` — validated CI workflow YAML files cleanly (*verified on 2026-11-27*).
- `limactl validate --param "repoDir=$PWD" deploy/vm/lima.yaml` — validated Lima VM config (*verified on 2026-11-27*).
- `make vm-down && make vm-up` — booted `strata-dev` with Ubuntu 24.04, cgroup v2, XFS `prjquota` at `/var/lib/strata`, `crun`/`runc`/`runsc`, and Go `1.27.4` (*verified on 2026-11-27*).
- `./scripts/vm.sh exec go test -race ./...` — ran Go tests inside VM cleanly (*verified on 2026-11-27*).
- `./scripts/vm.sh exec sudo ./scripts/probe-host.sh /var/lib/strata` — ran full privileged host capability probe inside `strata-dev` (*verified on 2026-11-27*).
- `./scripts/probe-host.sh /var/lib/strata` — ran unprivileged host baseline probe on Fedora 43 (*verified on 2026-11-27*).
