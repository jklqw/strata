# Phase S1 Report — Foundation (`phase/01-foundation`)

> **Date:** 2026-11-27
> **Plan IDs:** `S012`–`S020` (plus `0d9d5ec` `nobody` VM `SO_PEERCRED` test helper fix)
> **Status:** Complete (awaiting human confirmation before merging `--no-ff` to `main`)

## What Shipped

- **Config (`S012`, `5415444`):** `internal/config` YAML loader, `STRATA_*` env overrides, strict startup validation (`runtime_driver`, `quota_mode`, limits, paths, cipher, chunking, auth requirements), [`config.example.yaml`](../../config.example.yaml), and [`docs/configuration.md`](../configuration.md).
- **SQLite Store (`S013`, `d3f90ad`):** `internal/store` backed by pure-Go `modernc.org/sqlite v1.63.0` (`CGO_ENABLED=0`, WAL mode, `busy_timeout=5000`, `foreign_keys=ON`) with embedded transactional migrations (`0001_init.sql`) creating all 11 core tables (`layers`, `images`, `sandboxes`, `checkpoints`, `chunks`, `events`, `jobs`, `hooks_deliveries`, `subid_allocations`, `host_state`, `schema_migrations`).
- **Structured Logging (`S014`, `da01951`):** `internal/log` wrapping `log/slog` with JSON/text formats, context correlation IDs (`request_id`, `job_id`, `sandbox_id`, `owner_id`), and recursive secret/token/Authorization/Cookie/PEM redaction.
- **HTTP API Skeleton & Auth (`S015`, `7da0ebf`, `0d9d5ec`):** `internal/api` + `cmd/stratad` daemon wiring + [`api/openapi.yaml`](../../api/openapi.yaml):
  - Unix socket listener (`SO_PEERCRED` check permitting root `uid=0` or `strata` group; unauthenticated/wrong-group callers rejected with HTTP `403`, verified both in unit tests and as `nobody` `65534:65534` inside `strata-dev`).
  - Optional mTLS TCP listener (`RequireAndVerifyClientCert` against configured CA + optional bearer token + `http.MaxBytesReader` request body cap returning HTTP `413`).
  - Canonical JSON errors with `request_id`, `/healthz`, `/readyz`.
- **Events & SSE (`S016`, `889b9ca`):** `internal/events` in-process fan-out bus + bounded SQLite ring (default `10,000` events, auto-pruned) and race-free `GET /v1/events` SSE streaming supporting `Last-Event-ID` resumption and `owner_id` / `sandbox_id` / `type` filters.
- **Go Client & CLI Skeleton (`S017`, `cbc385c`):** `pkg/client` (Unix socket / TLS / bearer HTTP+SSE client) and `cmd/strata` (`version [--server]`, `host`, `events [--follow]`, `doctor`, `-o table|json`, bash/zsh/fish shell completion, documented exit codes `0`–`5`) + [`docs/cli.md`](../cli.md). Cross-compiles cleanly (`CGO_ENABLED=0`) for `linux`, `darwin`, and `windows` `amd64`/`arm64`.
- **Host Capability Checker & Doctor (`S018`, `55d064f`):** `internal/host`, `GET /v1/host`, and `strata doctor` verifying all Phase-0 spike requirements:
  - Kernel (`>= 6.1`) and live `X-mount.idmap` + `overlay` probe (`redirect_dir=off,metacopy=off,index=off,xino=off`)
  - Cgroup v2 controllers (`cpu cpuset io memory pids`, `cgroup.freeze`, `cpu.max.burst`, `memory.oom.group`, `memory.swap.max`)
  - Dual-projid XFS `prjquota` accounting/enforcement check (explicitly rejecting `btrfs` per ADR-0004)
  - `net.ipv4.ip_forward`, `net.ipv4.ping_group_range`, `kernel.apparmor_restrict_unprivileged_userns`, `crun`/`runc`/`runsc`/`nft`/`tc`/`ip` binaries, and unencrypted `data_dir` warning.
- **Persistent Job Runner (`S019`, `49e7b23`):** `internal/jobs` with SQLite persistence, progress/status updates (`queued`, `running`, `completed`, `failed`, `canceled`), cooperative cancellation, `GET /v1/jobs/{id}`, `POST /v1/jobs/{id}:cancel`, `pkg/client` `GetJob`/`CancelJob`, event emission, and automatic crash-resume of interrupted `queued`/`running` jobs across daemon restarts.
- **Integration Harness & Leak Detector (`S020`, `6bc3fd7`):** `internal/testharness` gated by `STRATA_ITEST=1 -tags=integration` capturing host pre/post snapshots across mounts (including idmapped bind mounts & `overlay`), network namespaces, veth pairs, cgroups, `nftables` tables/chains/rules, `tc` qdiscs, and labeled/cgroup processes, proven via deliberate-leak self-test in `strata-dev`.

## Deferred / Known Issues

- **OpenAPI external linter (`B003`):** `npx @redocly/cli lint api/openapi.yaml` timed out reaching `registry.npmjs.org` (offline environment); `api/openapi.yaml` is validated syntactically with `python3 -c 'import yaml...'` instead. Run `redocly` once connected to npm or in CI.
- **Privileged CI (`B001`, `B002`):** Fedora host requires interactive `sudo` and GitHub Actions hosted runners lack privileged XFS/cgroups; all privileged checks run via `make vm-test` in `strata-dev`.
- **Cold startup probe latency:** `stratad` runs `host.CheckHost` once synchronously before serving `/readyz`, adding ~0.7s on cold start in `strata-dev` due to the live loopback XFS `chattr -p` dual-projid/overlay capability probes.
- **`strata doctor` expected VM warnings:** In `strata-dev`, `sysctl_net` (`net.ipv4.ip_forward=0`, enabled later during S3 net setup) and `storage_encryption` (loopback `/var/lib/strata` unencrypted dev XFS) report `WARN` as designed.

## Verification & Acceptance Commands

```bash
# Host checks (lint, vet, race unit tests, binaries, cross-compile, vuln & secret scan)
make lint test build
make vuln secrets
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./cmd/strata ./pkg/client
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/strata ./pkg/client

# OpenAPI syntactic/structure validation (local)
python3 -c 'import yaml; d=yaml.safe_load(open("api/openapi.yaml")); assert d["openapi"].startswith("3.1"); print(sorted(d["paths"]))'

# Privileged VM integration suite (includes S015 nobody SO_PEERCRED, S018 live host checks, S020 leak detector self-test)
make vm-test
```
