# Verified Commands

All commands here were executed and verified on the noted date.

- `git branch main HEAD && git checkout -b phase/00-spike main` — created `main` and switched to `phase/00-spike` (*verified on 2026-11-27*).
- `curl -s https://go.dev/VERSION?m=text` — returned `go1.27.4` (*verified on 2026-11-27*).
- `golangci-lint config verify` — verified `.golangci.yml` v2 schema (*verified on 2026-11-27*).
- `make hooks && make lint test build` — 0 lint issues, `go vet`, `go test -race ./...`, and built `bin/{stratad,strata,strata-init}` (*verified on 2026-11-27*).
- `make vuln secrets` — `govulncheck ./...` (0 vulnerabilities) and `gitleaks git --no-banner` (0 leaks) (*verified on 2026-11-27*).
- `uvx yamllint -c .yamllint.yml .github/workflows .yamllint.yml` — validated CI workflow YAML files cleanly (*verified on 2026-11-27*).
