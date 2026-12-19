# Strata Observability & Metrics Catalog

## Stats APIs (`internal/stats`)

| Endpoint | Description |
|---|---|
| `GET /v1/sandboxes/{id}/stats` | Latest sample for one sandbox (`?history=N` includes bounded ring history, default 15 min @ 5s resolution). |
| `GET /v1/stats?owner=<id>` | Latest sample for every running/paused sandbox of an owner (all if omitted). |
| `GET /v1/sandboxes/{id}/stats/stream` | SSE stream (`event: stats`, 15s heartbeat, global cap 64 / per-sandbox cap 8, non-blocking slow-consumer drop). |

Fields: `mem_current_bytes`, `mem_peak_bytes`, `mem_limit_bytes`, `mem_high_events`, `cpu_usage_usec`, `cpu_percent` (normalized by allocated CPUs), `cpu_throttled_usec`, `io_read_bytes`/`io_write_bytes`, `io_read_bps`/`io_write_bps`, `pids_current`, `net_rx_bytes`/`net_tx_bytes`, `net_rx_bps`/`net_tx_bps`, `disk_home_bytes`, `disk_system_bytes`, `disk_limit_bytes` (TTL-cached from quota manager), `state`, `uptime_s`.

## Prometheus Endpoint (`internal/metrics`)

Served at `/metrics` on an optional loopback-only TCP listener (default disabled; optional bearer token file with constant-time compare).

| Metric | Type | Description |
|---|---|---|
| `strata_build_info{version}` | gauge | `stratad` build version (`1`). |
| `strata_daemon_healthy` | gauge | `1` if healthy, `0` otherwise. |
| `strata_job_queue_depth` | gauge | Current queued/running background jobs. |
| `strata_reconcile_drift_items` | gauge | Drift items observed on last reconcile. |
| `strata_gc_runs_total` / `strata_gc_errors_total` | counter | Total GC sweeps and failures. |
| `strata_blobstore_ops_total` / `_duration_ms_sum` / `_errors_total` | counter | BlobStore operation count, latency sum (ms), errors. |
| `strata_hook_deliveries_total{outcome}` | counter | Webhook delivery count (`ok`/`error`). |
| `strata_metrics_sandboxes_omitted` | gauge | Sandboxes omitted due to `MaxSandboxSeries` cardinality cap (default `500`). |
| `strata_sandbox_memory_bytes{sandbox_id,owner_hash}` | gauge | Current memory bytes (`owner_hash` = 12-hex SHA-256 prefix; raw owner ID never exported). |
| `strata_sandbox_cpu_percent{sandbox_id,owner_hash}` | gauge | Normalized CPU usage percentage. |
| `strata_sandbox_pids_current{sandbox_id,owner_hash}` | gauge | Current PIDs in sandbox. |
| `strata_sandbox_disk_home_bytes{sandbox_id,owner_hash}` | gauge | Sandbox home directory bytes. |
| `strata_sandbox_disk_system_bytes{sandbox_id,owner_hash}` | gauge | Sandbox system diff bytes. |
