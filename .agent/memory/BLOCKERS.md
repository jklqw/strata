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

## B003 — Offline npm registry blocks npx @redocly/cli OpenAPI lint [RESOLVED]
- **Observed:** 2026-11-27 (`S015`, `S019`): `npx @redocly/cli lint api/openapi.yaml` timed out connecting to `registry.npmjs.org`.
- **Resolved:** 2026-11-29 (`phase/02-images`): Replaced `npx @redocly/cli` in `.github/workflows/ci.yml` with offline Go validation (`TestOpenAPISpecValidationOffline` in `internal/api/openapi_test.go`) powered by pinned `github.com/pb33f/libopenapi v0.44.0` + `github.com/pb33f/libopenapi-validator v0.16.5` (`govulncheck`: 0 vulnerabilities, zero network access required).

## B004 — `crun exec: error loading config.json` cold-VM-boot flake [MITIGATED]
- **Observed:** 2026-12-04 on the first `scripts/demo-s3b.sh` run immediately after a cold `strata-dev` VM boot; did not reproduce in later N=50 stress runs (`TestExecStressImmediatelyAfterLifecycleTransitionsVM`).
- **Status:** **MITIGATED** (commit `273f777`). `CrunRuncDriver.Exec` now captures `stderr` even when `opts.Stderr != nil` and classifies `ErrTransient`, while `Controller.Exec`/`ExecPTY` wait for live `StatusRunning` + `strata-init: ready` and perform bounded retries only on classified transient errors while live container state stays `running`.
- **Gap (root cause NOT proven):** Why `<rt_root>/<id>/config.json` appeared absent/unreadable right after the cold VM boot is NOT proven (possibilities include first-boot loopback XFS writeback/ordering or runtime state creation timing before `status` -> `config.json` visibility).
- **If it ever recurs, capture immediately:**
  1. `ls -la <rt_root>/<id>/` and `stat <rt_root>/<id>/{status,config.json,seccomp.bpf}` + `cat <rt_root>/<id>/status`.
  2. `crun --root <rt_root> state <id>` and `<sbDir>/logs/console.log`.
  3. Full `<data_dir>/logs/` or `stratad` stderr + `dmesg -T | tail -n 50` (XFS/loopback/AppArmor warnings).
  4. Exact `crun` stderr and timestamps around `:start` vs `exec`.

## B005 — PikaOS 4 host missing `qemu-system-x86` and `.git` read-only in terminal sandbox [PARTIALLY RESOLVED]
- **Observed:** 2026-12-12 on fresh PikaOS 4 (`7.3.8-pikaos` `x86_64`) host: `qemu-system-x86_64` was missing, and the agent terminal sandbox mounts `.git` read-only (`Read-only file system` on `.git/index.lock`).
- **Resolved / Remaining:** User installed `qemu-system-x86` (`1:11.0.2+ds-2`) on 2026-12-12 so `strata-dev` Lima KVM VM boots and runs all suites cleanly. `.git` remains read-only inside the agent terminal sandbox, so pending commits are batched into a ready-to-paste git block for the user.

## B006 — `govulncheck` reports 4 new Go `1.27.4` stdlib advisories [RESOLVED]
- **Observed:** 2026-12-12 (`vuln.go.dev` DB updated `2026-12-11`): `GO-2026-7052`, `GO-2026-7051`, `GO-2026-7049`, `GO-2026-7038` in `go1.27.4` stdlib (`net/http`, `net/http/httputil`, `encoding/json`), all fixed in `go1.27.5`.
- **Resolved:** 2026-12-12/13 per user instruction: bumped pinned Go to `1.27.5` (SHA-256 verified against `go.dev/dl/?mode=json` and `dl.google.com/go/*.sha256`), installed on host + VM, `govulncheck ./...` reports `0` vulnerabilities.

