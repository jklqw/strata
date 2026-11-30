# Changelog

All notable changes to Strata are documented in this file.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- Bootstrapped repository layout, Go module (`go1.27.4`), Makefile targets, linter configuration, git commit hooks, and README skeleton (`S001`–`S002`).
- Added GitHub Actions CI workflows (`lint`, `unit`, cross-platform `build` matrix, `govulncheck`, `gitleaks`, `openapi-lint` stub, and manual/nightly privileged stub) (`S003`).
- Added Ubuntu 24.04 dev VM definition (`deploy/vm/lima.yaml`, `deploy/vm/Vagrantfile`, `deploy/vm/provision.sh`, `scripts/vm.sh`, `docs/dev-vm.md`) with cgroup v2, XFS `prjquota` loopback volume (20 GiB, 8 GiB VM RAM, SHA-256 verified downloads), `crun`/`runc`/`runsc`, and Go `1.27.4` (`S004`, `fix(dev)`).
- Added host capability probe script (`scripts/probe-host.sh`) and recorded baseline results for the Ubuntu 24.04 dev VM and Fedora 43 host in `docs/spike/host-probe.md` (`S005`).
- Executed Phase S0 spikes and recorded verified measurements in `docs/spike/{overlay,runtime-a,runtime-b,quota,checkpoint,report}.md` (`S006`–`S011`).
- Finalized architectural decisions `ADR-0001`..`ADR-0010` (`docs/adr/`) and Phase S0 report (`docs/phase-reports/phase-00.md`), selecting `crun + userns + idmapped overlay`, dual XFS `prjquota`, and encrypted FastCDC checkpoints (`S011`).
- Added configuration loader, `STRATA_*` env overrides, strict startup validation, `config.example.yaml`, and `docs/configuration.md` (`S012`).
- Added pure-Go SQLite store (`modernc.org/sqlite`) with WAL mode, 5000ms busy timeout, foreign keys, and embedded transactional forward migrations for all core tables (`S013`).
- Added structured `log/slog` logger with context correlation IDs (`request_id`, `job_id`, `sandbox_id`, `owner_id`) and recursive secret/token/PEM redaction (`S014`).
- Added HTTP API server skeleton (`internal/api`), OpenAPI 3.1 skeleton (`api/openapi.yaml`), `stratad` daemon wiring, `/healthz` and `/readyz`, request size caps, canonical JSON errors, and deny-by-default auth (`SO_PEERCRED` root/`strata`-group + mTLS/bearer TLS TCP) (`S015`).
- Added persisted SQLite event ring bus (`internal/events`), race-free `GET /v1/events` SSE endpoint with `Last-Event-ID` resumption and filters, and wired it into `stratad` (`S016`).
- Added Go HTTP/SSE client library (`pkg/client`) and `strata` CLI skeleton (`version`, `host`, `events`, `-o table|json`, bash/zsh/fish completion, and documented exit codes) (`S017`).
- Added Linux host capability checker (`internal/host`), `GET /v1/host` endpoint, and `strata doctor` command checking kernel/idmap overlay, cgroups v2, dual-projid XFS `prjquota` (rejecting `btrfs`), `ip_forward`, `ping_group_range`, AppArmor userns state, runtime/network binaries, and encryption-at-rest warning (`S018`).
- Added SQLite-backed persistent job runner (`internal/jobs`) with progress reporting, event emission, cooperative cancellation (`GET /v1/jobs/{id}`, `POST /v1/jobs/{id}:cancel`), `pkg/client` job methods, and crash-resume recovery (`S019`).
- Added gated integration harness and host leak detector (`internal/testharness`, `STRATA_ITEST=1`) catching leaked overlay/idmapped bind mounts, network namespaces, veths, cgroups, nftables tables/rules, tc qdiscs, and labeled processes with unit and live VM deliberate-leak self-tests (`S020`).
- Added content-addressed immutable layer store (`internal/layers`) with deterministic `strata-layer-tree-v1` SHA-256 digests, cheap `.sealed` metadata+stat markers for mount verification, `0555` root-owned locking, `openat2` reads, SQLite sync, and reference-safe GC (`S021`).
- Added image manifest format and registry (`internal/images`) enforcing semantic versions, <= 10-layer limits, base-first ordering, inspect/verify SBOM aggregation, sandbox-safe deletion, and layer GC (`S022`).
- Added declarative `strata.image/v1` recipe format and resumable, cache-friendly `mmdebstrap` base layer builder (`internal/imagebuild`) using `--dpkgopt=force-unsafe-io` + pre-seal `syncFS()`, persistent APT cache bind mounts, temporary build drop-in cleanup, capability stripping, and `dpkg` SBOM extraction (`S023`).
- Added image build/list/inspect/verify/rm/gc and layer list/inspect HTTP endpoints (`api/openapi.yaml`), Go client methods (`pkg/client`), `image.build` job handler (`internal/imagebuild`), and `strata image {build,ls,inspect,verify,rm,gc,layers}` CLI commands with SBOM output (`S024`).
- Added `ubuntu-24.04@1.0.0` base layer recipe (`images/base/ubuntu-24.04.yaml`) containing the full section-8 package set, `C.UTF-8` locale, stripped `/usr/bin/ping` capabilities (`setcap -r`), and static `strata-init` placeholder binary (`cmd/strata-init`), verified via chroot, idmapped bind mount, and `crun` user-namespace smoke tests (`S025`).
- Added 5 non-apt, SHA-256-verified toolchain layer recipes (`go` 1.27.4, `node-lts` 24.22.3, `python-3.12` 3.12.16 + `uv` 0.13.10, `jdk-21` 21.0.13+1.2, `rust` 1.100.1) under `images/toolchains/` installed to `/opt/strata/toolchains/<name>/` and activated via `/etc/profile.d/strata-<name>.sh`, strictly isolated from dpkg/apt state (`internal/imagebuild/toolchain.go`), verified across all 5 singles, 10 pairs, full 6-layer OverlayFS stack, and 6-idmap `crun` userns (`S026`).
- Added daemon-lifetime `layers.MountVerifier`, `images.Registry.PrepareMount` / `ResolveToolchain`, and `layer.tampered` event publication in `stratad`, performing cheap `.sealed` + `ComputeStatDigest` checks on first mount after daemon start, caching verified digests for subsequent mounts without re-hashing, and refusing to mount tampered or unsealed layers (`S027`).
- Documented layer storage, deterministic tree digests, cheap first-mount verification vs full verification, `ubuntu-24.04` base build behavior, non-apt composable toolchains, and explicit GC in `docs/images.md`, synced with `docs/cli.md` and `README.md` (`S028`).
- Added OverlayFS mount manager (`internal/overlay`) with verified `PrepareMount` layer resolution, per-sandbox `X-mount.idmap` lower bind mounts (ADR-0003), `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` path safety, `sandbox_mounts` crash-tracking migration (`0002_sandbox_mounts.sql`), 4095-byte kernel option guard, full rollback on mount failure, idempotent lazy-safe unmounting, and a no-shell-invocation guard test across `internal/` (`S029`).
- Added sandbox model, §9.1 spec validation (reserved/prefix-banned usernames, name regex, UID bounds, resource limits maxima, swap=0), `openat2`-rooted directory layout with pre-chowned `upper`/`work`/`home`, dual XFS `proj_id` placeholder reservation (ADR-0004), soft-delete vs audited purge, CRUD HTTP endpoints (`/v1/sandboxes`), OpenAPI 3.1 schemas (`api/openapi.yaml`), `pkg/client` methods, and `stratad` route wiring (`S030`).


