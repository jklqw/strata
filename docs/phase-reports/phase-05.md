# Phase S5 Report — Resources, Idle, Scheduling & Observability (`phase/05-ops`)

- **Date:** 2026-12-19
- **Branch:** `phase/05-ops` (NOT merged yet; awaiting human review)
- **Plan range:** `S067`–`S079` plus `W1`, `X2`, `F9`–`F15`

## 1. What Shipped

| Item | Commit | Summary |
|---|---|---|
| `S067` `feat(stats)` | `acda544` | Rooted cgroup v2 & sysfs veth readers, TTL disk cache, 15-min bounded ring, normalized CPU/IO/net rate math w/ counter-reset safety, non-blocking pub/sub, 200-sandbox benchmark (`936 µs/op` `-race`). |
| `S068` `feat(metrics)` | `1f1b088`, `438c43e` | `GET /v1/stats`, `/v1/sandboxes/{id}/stats`, `/v1/sandboxes/{id}/stats/stream` (SSE w/ heartbeat & caps), Prometheus v0.0.4 `Registry` (bounded cardinality + hashed `owner_hash` + bearer token auth), `docs/observability.md`, wired in `cmd/stratad` + `api/openapi.yaml`. |
| `S069` `feat(usage)` | `3573d08` | Extended `internal/usage` with `state`, `disk_usage_pct`, `shared_base_bytes` (informational, excluded), `last_measured_at`, cold-sandbox cached disk values, and per-sandbox attribution breakdown on `OwnerUsage`. |
| `S070` `feat(idle)` | `eac19c6` | Pure `Evaluate()` rules (all exclusions + `freeze_after_s`), per-sandbox `TryLock`, bounded parallel checkpoint semaphore, store-down stop-without-evict fallback. |
| `S071` `feat(sched)` | `497aaa0` | `0021_sched_reservations.sql`, atomic SQLite `Reserve`/`Release`/`Reconcile`/`Snapshot`, `CapacityError` w/ same-owner-only `candidates`, 50-concurrent-starts race test. |
| `S072` `feat(oom)` | `fab5d18` | `0022_oom_history.sql`, bounded `OOMHistoryStore` (50 rows/sandbox), `OOMRestartTracker` (`none` default + bounded exponential-backoff cap). |
| `X2` `feat(console)` | `b4cc7bc` | Non-running tab guards, `hook_failed` & `capacity_exceeded` candidate list UX, editable `idle_policy`, OOM Events card, 10-min Phase S5 walkthrough in `docs/console.md`. |
| `W1` `feat(ops)` / `feat(cli)` | `c42195d`, `9d1f5aa` | Wired `metrics`, `idle`, `sched`, `oom` (`GET /v1/sandboxes/{id}/oom`) into `cmd/stratad`, `api/openapi.yaml`, and `runtime.Controller`; added `strata stats` CLI & `pkg/client` helpers. |
| `S073` `feat(abuse)` | `0ddd242` | 5 sliding-window detectors (`cpu_sustained`, `conn_rate`, `port_scan`, `blocked_port_hits`, `bw_saturation`), cooldown dedup, structured `abuse.suspect` events, optional auto-throttle callback. |
| `S074` `feat(pause)` | `e958a8c` | Connected `idle.Detector` `ActionFreeze` to `Controller.Pause` (`sandbox.idle_paused`) and added `Controller.EnsureRunning` auto-thaw under per-sandbox lock. |
| `S075` `feat(cache)` | `ba8f812` | Owner-isolated (`sha256(owner)`) LRU disk cache for encrypted opaque chunks, atomic `0600` temp+fsync+rename, active-reader refcount pinning, startup reconciliation, corrupt-file fallback. |
| `S076` `feat(limits)` | `6a810c6` | `Controller.ApplyLiveLimits` coordinating scheduler reservation, cgroup v2 `ApplyLimits`, and quota `EnsureSandbox` with rollback on failure. |
| `S077` `feat(host)` | `8be593b` | Hardened `deploy/strata-daemon.slice` & `deploy/stratad.service` (`systemd-analyze verify` 0 unit syntax errors) + `Scheduler` `ReserveMemoryMB`/`ReserveCPUMillis` headroom. |
| `S078` `test(ops)` | this commit | Gated 50-sandbox churn soak test (`internal/ops/ops_integration_test.go`, `proj_id_base: 265000`). |
| `S079` `docs(ops)` | this commit | `docs/operations.md`, all 6 runbooks under `docs/runbooks/`, `CHANGELOG.md`, and this report. |

| `F14` `fix(ops)` | `81234d0` | Wired `PATCH /v1/sandboxes/{id}` → `Controller.ApplyLiveLimits` (audit + rollback + `CapacityDetails` unwrap), `ReserveDiskMB` + `HostMemoryMB`/`HostCPUMillis`/`DiskStats` into `sched.Scheduler`, and `daemon_protection` (`oom_score_adj`) check in `strata doctor`. |
| `F15` `test(ops)` | this commit | Added live VM subtests `live_limits`, `freeze_auto_thaw`, `idle_auto_stop`, `oom`, `admission` in `internal/ops/ops_integration_test.go`; fixed `writeControllerError` `409 capacity_exceeded` mapping and `Controller.stopLocked` reservation leak. |

## 2. Verification Summary (Real Host & VM Results — 2026-12-25)

- **Host verified (`PASS`):** `make lint test build vuln secrets && golangci-lint run --build-tags=integration ./...` (see commit footer/final report).
- **VM `systemd-analyze verify` (`PASS`):** `deploy/strata-daemon.slice` and `deploy/stratad.service` verified inside Ubuntu 24.04 `strata-dev` with **0 unit syntax/hardening errors**.
- **VM full Phase S5 ops acceptance + 50-sandbox churn soak (`PASS`, `EXIT=0`, `87.99s`):** self-contained `TestOpsSuiteAnd50SandboxChurnSoakVM` (`internal/ops/ops_integration_test.go`, isolated temp dir on XFS `prjquota`, `proj_id_base=265000`, `testharness.AssertClean` **0 leaks**):
  - `live_limits`: **PASS (0.31s)** (`memory.max` + `pids.max` updated live without restart)
  - `freeze_auto_thaw`: **PASS (0.37s)** (`cgroup.freeze == 1` then transparent auto-thaw on `exec`)
  - `idle_auto_stop`: **PASS (11.43s)** (auto-stop after final checkpoint; `keep_alive` stayed running)
  - `oom`: **PASS (21.57s)** (`sandbox.oom` SSE event + `GET /v1/sandboxes/{id}/oom` history)
  - `admission`: **PASS (2.26s)** (HTTP `409 capacity_exceeded` with same-owner `candidates`)
  - `50-sandbox churn soak`: **`cycles=50 wall=36.66s stratad_VmHWM=42368 kB`**, **`0` errors**, **`0` leaked reservations**, **`0` leaked host resources**.
- **No tests weakened or skipped in existing suites.**

## 3. Demo Steps

```bash
./scripts/dev-console.sh
# Follow the 10-minute Phase S5 walkthrough in docs/console.md.
# Query live stats:
strata --host unix:///run/strata-dev-console/strata.sock stats
```
