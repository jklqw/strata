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
- `make vm-test` — executed gated integration Go test run (`STRATA_ITEST=1 go test -v -tags=integration ./...`) inside `strata-dev` (*verified on 2026-11-27*).
- `./scripts/vm.sh exec sudo bash /workspace/strata/spikes/s006-overlay/run.sh` — ran S006 shared-lower density vs full-copy spike (*verified on 2026-11-27*).
- `./scripts/vm.sh exec sudo bash /workspace/strata/spikes/s007-runtime-a/run.sh` — ran S007 `crun` + `userns` + idmapped overlay spike (*verified on 2026-11-27*).
- `./scripts/vm.sh exec sudo bash /workspace/strata/spikes/s008-runtime-b/run.sh` — ran S008 `runsc --overlay2=none` spike (*verified on 2026-11-27*).
- `./scripts/vm.sh exec sudo bash /workspace/strata/spikes/s009-quota/run.sh` — ran S009 dual XFS `prjquota` spike (*verified on 2026-11-27*).
- `CGO_ENABLED=0 GOOS=linux go build -o bin/s010-spike ./spikes/s010-checkpoint && ./scripts/vm.sh exec sudo /workspace/strata/bin/s010-spike` — ran S010 complex fixture round-trip & 1 GiB incremental CDC/AEAD spike on XFS (*verified on 2026-11-27*).
- `./scripts/vm.sh exec sudo bash -c 'fstrim -v /var/lib/strata && fstrim -v /'` — reclaimed sparse VM disk blocks cleanly (*verified on 2026-11-27*).
- `CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./cmd/strata ./pkg/client && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/strata ./pkg/client` — verified client/CLI cross-compilation (*verified on 2026-11-27*).
- `python3 -c 'import yaml; d=yaml.safe_load(open("api/openapi.yaml")); print(sorted(d["paths"]))'` — parsed OpenAPI 3.1 YAML cleanly (`['/healthz', '/readyz', '/v1/events', '/v1/host', '/v1/jobs/{id}', '/v1/jobs/{id}:cancel']`) (*verified on 2026-11-27*).
- `./scripts/vm.sh exec sudo /workspace/strata/bin/strata doctor --host unix:///run/strata/strata.sock --remote` — verified remote doctor checks against running `stratad` inside VM (*verified on 2026-11-27*).
- `go test -count=1 -race -run TestOpenAPISpecValidationOffline ./internal/api` — offline OpenAPI 3.1 validation via `libopenapi` (`0.34s`, `B003` resolved) (*verified on 2026-11-30*).
- `make lint && go test -count=1 -race ./... && make build vuln secrets` — `golangci-lint` `0` issues, all 15 tested Go packages pass uncached with `-race`, binaries built, `govulncheck` `0` vulns, `gitleaks` `43` commits `0` leaks (*verified on 2026-11-30*).
- `make vm-test` — full privileged VM integration suite (`STRATA_ITEST=1 go test -v -p 1 -timeout=60m -tags=integration ./...`) passed across all 15 tested packages incl. `internal/imagebuild` (`1450.794s`) and `internal/layers` (*verified on 2026-11-30*).
- `./scripts/vm.sh exec sudo -E ./scripts/demo-s3a.sh` — verified live S3A sandbox start/exec/userns UID map/seccomp/`ubuntu-24.04@1.0.1` `apt-get` + `go`/stop/purge cycle (*verified on 2026-12-04*).
- `./scripts/vm.sh exec sudo -E ./scripts/demo-s3b.sh` — verified live `strata-init` PID 1, `alice` UID `10000`, `sudo -n`, `apt 2.7.14`, cgroups v2 `:pause`/`:resume`, live `PATCH` memory limit, OOM -> `sandbox.oom` SSE, `:restart`, and `kill -9 stratad` startup `Reconcile` (*verified on 2026-12-04*).
- `./scripts/vm.sh exec sudo -E env "PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" STRATA_ITEST=1 go test -v -count=1 -p 1 -timeout=15m -tags=integration ./internal/logs ./internal/exec ./internal/pty ./internal/runtime` — all 4 privileged VM packages passed cleanly (*verified on 2026-12-05*).
- `./scripts/vm.sh exec sudo -E env "PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" bash /workspace/strata/scripts/demo-s3d.sh` — verified live CLI lifecycle, Home API symlink refusal, dual XFS `prjquota`, port discovery, WebSocket TCP tunnel, console log redaction, SQLite `exec_audit`, and zero leaks (*verified on 2026-12-05*).
- `make lint && go test -count=1 -race ./... && make build vuln secrets` — `0` lint issues, all tested Go packages pass uncached `-race`, binaries built, `govulncheck` `0` vulns (`go1.27.5`), `gitleaks` `78` commits `0` leaks (*verified on 2026-12-13*).
- `./scripts/vm.sh exec sudo -E env "PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" STRATA_ITEST=1 go test -v -count=1 -p 1 -timeout=45m -tags=integration -run 'TestUbuntu2404BaseRecipeLiveVM|TestToolchainComposabilityMatrixLiveVM' ./internal/imagebuild` — rebuilt `ubuntu-24.04@1.0.1` + all 5 toolchain layers (`go`, `node-lts`, `python-3.12`, `jdk-21`, `rust`) and verified all 5 singles + 10 pairs + full stack + `crun userns` (`1435.917s`) (*verified on 2026-12-13*).
- `./scripts/vm.sh exec sudo -E env "PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" STRATA_ITEST=1 go test -v -count=1 -p 1 -timeout=30m -tags=integration ./cmd/strata ./cmd/strata-init ./internal/{cgroup,exec,home,host,layers,logs,net,nft,overlay,ports,pty,quota,runtime,testharness,userns}` + `demo-s3{a,b,c,d}.sh` — all 17 VM packages + all 4 demos passed sequentially with zero leaks (*verified on 2026-12-13*).
- 3-round cold VM boot flake hunt (`./scripts/vm.sh down && ./scripts/vm.sh up` -> `TestExecStressImmediatelyAfterLifecycleTransitionsVM` + `demo-s3b.sh`) — `COLD_BOOT_HUNT_EXIT=0` (3/3 rounds PASS) (*verified on 2026-12-13*).
- `make lint && golangci-lint run --build-tags=integration ./internal/snapshot ./internal/checkpoint ./internal/restore && make test build vuln secrets && go test -count=1 -race ./...` — `0` lint issues, all tested Go packages PASS uncached with `-race` (`manifest` `26.058s`, `snapshot` `4.891s`, `checkpoint` `3.690s`, `restore` `2.679s`), binaries built, `govulncheck` `0` vulns, `gitleaks` `94` commits `0` leaks (*verified on 2026-12-13*).
- `./scripts/vm.sh exec sudo -E env "PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" STRATA_ITEST=1 go test -v -count=1 -p 1 -timeout=30m -tags=integration ./internal/snapshot ./internal/checkpoint ./internal/restore` — PASS across `internal/snapshot` (`6.722s`), `internal/checkpoint` (`31.316s`), and `internal/restore` (`145.585s`) with zero leaks (*verified on 2026-12-13*).


