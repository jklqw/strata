# Strata Operations Guide

This guide covers day-2 operation of `stratad` across Phase S5 subsystems (`S067`–`S079`).

## 1. Background Loops & Lifecycle

| Loop | Package | Default Cadence | Safety Properties |
|---|---|---|---|
| Stats Collector | `internal/stats` | `5s` | Rooted cgroup/sysfs reads, 15-min bounded ring, TTL disk cache (`30s`), non-blocking pub/sub, `Remove()` cleanup on stop/delete, panic recovery. |
| Prometheus `/metrics` | `internal/metrics` | on scrape | Optional loopback TCP listener (`metrics.listen`, default off), optional bearer token (`crypto/subtle`), capped sandbox series (`500`), hashed `owner_hash`. |
| Idle Detector | `internal/idle` | `15s` | Per-sandbox `TryLock`, bounded parallel final checkpoints (`2`), store-down stop-without-evict fallback, `freeze_after_s` → `Pause` (`sandbox.idle_paused`), `stop_after_s` → checkpoint+stop, `evict_after_s` → S059 eviction. |
| Scheduler | `internal/sched` | per-transition | Atomic SQLite reservations (`0021_sched_reservations.sql`), no memory overcommit (`mem_commit_ratio = 0.9`), `ReserveMemoryMB`/`ReserveCPUMillis` headroom, crash `Reconcile`. |
| Abuse Detectors | `internal/abuse` | per-sample | 5 sliding-window signals (`cpu_sustained`, `conn_rate`, `port_scan`, `blocked_port_hits`, `bw_saturation`), per-signal cooldown dedup, optional auto-throttle. |
| Chunk Cache | `internal/cache` | on Put/Get | Owner-isolated (`sha256(owner)`) LRU disk cache for already-encrypted chunks only, atomic `0600` writes, active-reader refcount pinning. |
| OOM History | `internal/cgroup` | inotify | Bounded `sandbox_oom_events` (`0022_oom_history.sql`, 50 rows/sandbox), `OOMRestartTracker` (`none` default, bounded exponential backoff). |
| Reconcile | `internal/runtime` | startup + periodic | Non-blocking `tryLockSandbox`; sweeps orphaned mounts, netns, veths, cgroups, nft sets, expired trash, and stale reservations. |

## 2. Hardening & Systemd Deployment

Install [deploy/strata-daemon.slice](../deploy/strata-daemon.slice), [deploy/stratad.service](../deploy/stratad.service), and [deploy/strata.tmpfiles.conf](../deploy/strata.tmpfiles.conf) with [deploy/install.sh](../deploy/install.sh):

- `MemoryMin=512M`, `CPUWeight=1000`, `OOMScoreAdjust=-500` protect `stratad` under sandbox pressure.
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `ReadWritePaths=/var/lib/strata /run/strata`, `SystemCallArchitectures=native`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK`, explicit minimal `CapabilityBoundingSet`.
- Validate with `systemd-analyze verify deploy/strata-daemon.slice deploy/stratad.service`.

### Install & Upgrade Procedure

```bash
# 1. Build binaries
make build

# 2. First-time idempotent install (creates group, dirs, 0600 master key, default config if absent, systemd units)
sudo ./deploy/install.sh
sudo systemctl enable --now stratad.service
sudo strata doctor

# 3. Safe upgrade (backs up existing binaries, preserves config & master key, atomic swap, restarts & checks health)
make build
sudo ./deploy/install.sh --upgrade
```

If a post-upgrade health check fails, `install.sh` prints the exact rollback commands using `/usr/local/bin/.strata-backup-<timestamp>/` and `systemctl restart stratad.service`. Always take an online backup (see [Disaster Recovery](runbooks/disaster-recovery.md)) before major upgrades.

## 3. Recommended Alert Rules (Prometheus)

- `strata_daemon_healthy == 0` for 1m → page (daemon unhealthy).
- `rate(strata_gc_errors_total[15m]) > 0` → warn (inspect GC logs & sanity brakes).
- `rate(strata_blobstore_errors_total[5m]) > 0.1` → warn (store outage; idle eviction blocks automatically).
- `strata_metrics_sandboxes_omitted > 0` → info (raise `metrics.max_sandbox_series` if needed).
- `increase(strata_abuse_suspect_total[10m]) > 0` → warn (follow [abuse-event.md](runbooks/abuse-event.md)).

## 4. Runbooks

- [Orphaned Mounts & Network Resources](runbooks/orphaned-mounts.md)
- [Disk Full (Host & Sandbox ENOSPC)](runbooks/disk-full.md)
- [Stuck Job](runbooks/stuck-job.md)
- [Restore Failed](runbooks/restore-failed.md)
- [Abuse Event (`abuse.suspect`)](runbooks/abuse-event.md)
- [Host Reboot & Post-Reboot Verification](runbooks/host-reboot.md)
- [Daemon State Backup & Disaster Recovery](runbooks/disaster-recovery.md)
