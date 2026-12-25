# Strata Configuration Reference

`stratad` reads YAML configuration from `/etc/strata/config.yaml` (or the path passed via `--config`) and overlays `STRATA_*` environment variables on top. Unknown YAML keys fail fast at startup, and **secrets are always referenced by file path (`*_file`) rather than inline values**.

See [`config.example.yaml`](../config.example.yaml) for a complete, validated template.

## Precedence

1. Built-in safe defaults (`config.Default()`)
2. YAML configuration file (`--config`)
3. `STRATA_*` environment variables

## Reference

| Key | Env Var | Default | Description & Constraints |
|---|---|---|---|
| `data_dir` | `STRATA_DATA_DIR` | `/var/lib/strata` | Root host state dir (must be absolute; XFS `prjquota` recommended per ADR-0004). |
| `listen.unix` | `STRATA_LISTEN_UNIX` | `/run/strata/strata.sock` | Unix domain socket path (must be absolute if set). |
| `listen.unix_group` | `STRATA_LISTEN_UNIX_GROUP` | `strata` | Permitted non-root client group via `SO_PEERCRED`. Socket is created with mode `0660` (`0:<gid>`, never `0666`). If empty (`""`) or the group does not exist on the host, `stratad` logs a warning and falls back to **root-only** access (`0660` owned by daemon `uid:gid`, `uid=0` only via `SO_PEERCRED`). |
| `listen.tcp` | `STRATA_LISTEN_TCP` | `""` | Optional `host:port` TCP listener (disabled by default). Requires `tls.*` + auth. |
| `listen.bearer_token_file` | `STRATA_LISTEN_BEARER_TOKEN_FILE` | `""` | File containing bearer token for TCP clients (alternative/addition to `tls.client_ca`). |
| `listen.max_request_bytes` | `STRATA_LISTEN_MAX_REQUEST_BYTES` | `1048576` | Default API JSON body limit in bytes (`> 0`). |
| `listen.rate_limit_read_rps` | `STRATA_LISTEN_RATE_LIMIT_READ_RPS` | `120` | Per-client read (`GET`/`HEAD`/`OPTIONS`) token-bucket refill rate. |
| `listen.rate_limit_read_burst` | `STRATA_LISTEN_RATE_LIMIT_READ_BURST` | `240` | Per-client read burst size. |
| `listen.rate_limit_mutate_rps` | `STRATA_LISTEN_RATE_LIMIT_MUTATE_RPS` | `20` | Per-client mutating (`POST`/`PATCH`/`PUT`/`DELETE`) token-bucket refill rate. |
| `listen.rate_limit_mutate_burst` | `STRATA_LISTEN_RATE_LIMIT_MUTATE_BURST` | `40` | Per-client mutating burst size (`429 rate_limited` + `Retry-After`). |
| `tls.cert` / `key` / `client_ca` | `STRATA_TLS_{CERT,KEY,CLIENT_CA}` | `""` | Server cert/key and mTLS client CA PEM paths. |
| `runtime.driver` | `STRATA_RUNTIME_DRIVER` | `crun` | OCI driver: `crun` (primary, ADR-0001), `runc`, or `runsc`. |
| `runtime.binary` | `STRATA_RUNTIME_BINARY` | `""` | Explicit binary path; empty resolves `<driver>` on `PATH`. |
| `runtime.root` | `STRATA_RUNTIME_ROOT` | `/run/strata/runtime` | OCI runtime state directory. |
| `userns.pool.base` / `size` / `count` | `STRATA_USERNS_POOL_*` | `200000` / `65536` / `4096` | Disjoint host UID/GID slices (`base >= 1000`, `size >= 65536`, `count >= 1`). |
| `net.bridge` | `STRATA_NET_BRIDGE` | `strata0` | Host bridge interface (`1..15` chars). |
| `net.cidr` | `STRATA_NET_CIDR` | `10.88.0.0/16` | IPv4 sandbox subnet (`<= /28`). |
| `net.dns_upstreams` | `STRATA_NET_DNS_UPSTREAMS` | `1.1.1.1,8.8.8.8` | Upstream DNS resolver IPs (comma-separated in env). |
| `net.blocked_ports` | `STRATA_NET_BLOCKED_PORTS` | `25,465,587` | Blocked outbound TCP ports (`1..65535`). |
| `net.allow_private` | `STRATA_NET_ALLOW_PRIVATE` | `[]` | Optional RFC1918 CIDRs permitted from sandboxes. |
| `quota.mode` | `STRATA_QUOTA_MODE` | `xfs-prjquota` | `xfs-prjquota`, `ext4-prjquota`, or `soft-du` (dev only). |
| `quota.proj_id_base` | `STRATA_QUOTA_PROJ_ID_BASE` | `10000` | Base ID for dual per-sandbox project IDs (`proj_sys`, `proj_home`, ADR-0004). |
| `limits.max.{memory_mb,cpu_millis,cpu_burst_millis,pids,disk_mb,net_egress_kbps}` | `STRATA_LIMITS_MAX_*` | `16384` MB / `4000` m / `8000` burst / `2048` pids / `51200` MB / `100000` KBps | Host hard ceilings for any sandbox spec. |
| `sched.mem_commit_ratio` | `STRATA_SCHED_MEM_COMMIT_RATIO` | `0.9` | Max memory reservation (`(0, 1.0]`, no overcommit). |
| `sched.cpu_overcommit` | `STRATA_SCHED_CPU_OVERCOMMIT` | `4.0` | CPU overcommit factor (`>= 1.0`). |
| `sched.disk_free_watermark_pct` | `STRATA_SCHED_DISK_FREE_WATERMARK_PCT` | `10` | Minimum free disk percentage before admission rejects (`1..99`). |
| `sched.max_sandboxes` | `STRATA_SCHED_MAX_SANDBOXES` | `200` | Hard sandbox count cap (`>= 1`). |
| `blobstore.type` | `STRATA_BLOBSTORE_TYPE` | `localfs` | `localfs` or `http` (Appendix A.1). |
| `blobstore.localfs.path` | `STRATA_BLOBSTORE_LOCALFS_PATH` | `<data_dir>/blobs` | Local blob directory (`os.Root`-confined `0700`/`0600` hex-namespaced `ab/cd/<id>` shards, fsynced atomic puts; defaults relative to `data_dir`). |
| `blobstore.http.{url,token_file,ca}` | `STRATA_BLOBSTORE_HTTP_*` | `""` | Remote Hearth HTTP BlobStore endpoint (HTTPS + bearer/mTLS, streaming `<= 16 MiB` blobs, `<= 1000` check batches, retryable-only backoff). |
| `keys.type` | `STRATA_KEYS_TYPE` | `local` | `local` or `http` (Appendix A.2). |
| `keys.local.master_key_file` | `STRATA_KEYS_LOCAL_MASTER_KEY_FILE` | `/etc/strata/master.key` | Local 32-byte master key file (must be a non-symlink regular file with mode `0600` owned by the daemon UID, non-zero; must exist before checkpoints). |
| `keys.http.{url,token_file,ca}` | `STRATA_KEYS_HTTP_*` | `""` | Remote Hearth `POST /v1/keys:derive` endpoint (HTTPS + bearer token or mTLS; derived owner keys cached in memory only with short TTL and best-effort zeroization on eviction). |
| `crypto.cipher` | `STRATA_CRYPTO_CIPHER` | `xchacha20poly1305` | `xchacha20poly1305` (default, 24-byte random nonce) or `aes256gcm` (12-byte random nonce with `2^32` per-key invocation cap; ADR-0006, ADR-0013 `STRB v2` envelope). |
| `chunk.{min,avg,max}` | `STRATA_CHUNK_{MIN,AVG,MAX}` | `262144` / `1048576` / `4194304` | Race-free FastCDC sizes in bytes (`4096 <= min < avg < max <= 16 MiB`; see [`docs/chunker.md`](chunker.md)). |
| `checkpoint.parallelism` / `zstd_level` | `STRATA_CHECKPOINT_*` | `4` / `3` | Concurrent workers (`1..64`) and Zstd compression level (`1..22`; skips incompressible chunks, bounded decompression in [`docs/chunker.md`](chunker.md)). |
| `checkpoint.keep_last_auto` / `keep_daily` / `keep_weekly` | `STRATA_CHECKPOINT_KEEP_*` | `5` / `0` / `0` | Default per-sandbox auto-checkpoint retention policy (`>= 0`; newest 2 checkpoints per scope and manual/labeled/pinned checkpoints are never auto-pruned). |
| `checkpoint.evict_trash_minutes` | `STRATA_CHECKPOINT_EVICT_TRASH_MINUTES` | `10` | Safety rollback window (`>= 0` minutes) before evicted local `upper/work/home` trash directories are permanently removed. |
| `gc.grace` | `STRATA_GC_GRACE` | `24h` | Retention window before unreferenced chunks may be deleted (minimum `1h`, enforced at config validation and in the GC service). |
| `gc.min_referenced_fraction` / `batch_size` / `max_deletes_per_sec` | `STRATA_GC_*` | `0.10` / `64` / `200` | GC sanity-brake minimum referenced ratio, sweep batch size, and delete rate cap. |
| `idle.defaults.*` | `STRATA_IDLE_DEFAULTS_*` | `300s` / `1800s` / `21600s` / `2.0%` | Default freeze/stop/evict timeouts and CPU threshold. |
| `cache.max_gb` | `STRATA_CACHE_MAX_GB` | `20` | Local encrypted-chunk cache limit in GiB (`>= 0`). |
| `abuse.*` | `STRATA_ABUSE_*` | `95%` / `5m` / `100/s` / `25` ports / `false` | Abuse detector thresholds and auto-throttle flag. |
| `events.ring` | `STRATA_EVENTS_RING` | `10000` | Persisted SQLite event ring capacity (`>= 100`). |
| `log.level` / `log.format` | `STRATA_LOG_{LEVEL,FORMAT}` | `info` / `json` | Log level (`debug\|info\|warn\|error`) and format (`json\|text`). |
| `hooks.timeout` / `hooks.max_timeout` | `STRATA_HOOKS_{TIMEOUT,MAX_TIMEOUT}` | `120s` / `300s` | Per-attempt webhook timeout and hard cap (`<= 15m`; Appendix A.3). |
| `hooks.max_attempts` / `hooks.backoff_base` | `STRATA_HOOKS_{MAX_ATTEMPTS,BACKOFF_BASE}` | `5` / `2s` | Max `post_stop` delivery attempts (`1..20`) and initial exponential backoff (`backoff_base * 2^(attempt-1)`). |
| `hooks.secrets_dir` | `STRATA_HOOKS_SECRETS_DIR` | `/etc/strata/hook-secrets` | Root-owned directory (`perm & 0022 == 0`) confining `hooks.secret_ref` `0600` key files via `openat2`. |
| `hooks.ca_file` | `STRATA_HOOKS_CA_FILE` | `""` | Optional custom PEM CA bundle for webhook HTTPS TLS verification (`MinVersion: TLSv1.2`). |
| `hooks.allow_cidrs` / `hooks.allow_hosts` | `STRATA_HOOKS_ALLOW_{CIDRS,HOSTS}` | `[]` / `[]` | Explicit SSRF/HTTP exceptions (for example `127.0.0.1/32`, `::1/128`, or `localhost` for a co-located Hearth). Entries overlapping link-local (`169.254.0.0/16`, `fe80::/10`), cloud metadata, multicast, `0.0.0.0/8`, unspecified/discard IPv6 (`::/128`, `100::/64`), Strata bridge CIDRs, non-canonical IP spellings, or prefixes broader than IPv4 `/8` / IPv6 `/32` are rejected at startup and reload. |
| `hooks.max_concurrent` / `hooks.max_per_sandbox_per_minute` | `STRATA_HOOKS_{MAX_CONCURRENT,MAX_PER_SANDBOX_PER_MINUTE}` | `8` / `30` | Bounded concurrent outbound webhook calls and per-sandbox delivery rate cap. |
| `hooks.max_response_bytes` | `STRATA_HOOKS_MAX_RESPONSE_BYTES` | `65536` | Upper bound on webhook HTTP response body size before aborting delivery. |
| `experimental.rebase` | `STRATA_EXPERIMENTAL_REBASE` | `false` | Enables `POST /v1/sandboxes/{id}:rebase` (`strata rebase`). Off by default; best-effort experimental rebase onto a newer base image. |
| `metrics.listen` / `metrics.bearer_token_file` / `metrics.max_sandbox_series` | — | `""` / `""` / `500` | Optional loopback-only Prometheus `/metrics` listener (default disabled), optional bearer token file, and per-sandbox series cardinality cap. |
| `host.reserve_mem_mb` / `host.reserve_cpu_millis` / `host.reserve_disk_mb` | — | `0` / `0` / `0` | OS/daemon headroom subtracted from host capacity before computing `sched` admission budgets. |
| `abuse.enabled` / `abuse.cooldown` / `abuse.blocked_port_hits` / `abuse.bw_pct` / `abuse.throttle_cpu_millis` / `abuse.throttle_egress_kbps` | — | `false` / `5m` / `10` / `90.0` / `0` / `0` | Sliding-window abuse detector controls, cooldown dedup window, and optional auto-throttle floors. |

## Related Documentation

- [`docs/runtime.md`](runtime.md) — runtime drivers, rootfs/userns, cgroups v2, disk quotas, exec/PTY, logs.
- [`docs/checkpoints.md`](checkpoints.md) — checkpoints, restore, retention, clone, streaming diff, and experimental rebase.
- [`docs/encryption.md`](encryption.md) — key hierarchy, `STRB v2` envelope, AAD, key rotation, rollback protection, threat model.
- [`docs/gc.md`](gc.md) — two-pass tombstone mark-and-sweep GC, provenance safety, sanity brakes, usage tracking.
- [`docs/eviction.md`](eviction.md) — warm↔cold eviction, F1 post-trash verification, lock order, cold-to-warm hydration.
- [`docs/hearth-contract.md`](hearth-contract.md) — Hearth Appendix A.1–A.3 BlobStore, KeyProvider, and webhook contracts.
- [`docs/security.md`](security.md) — sandbox isolation model, seccomp/capabilities, verification matrix, known limits.
- [`docs/networking.md`](networking.md) — pure-L3 veth/nft/tc topology, DNS, port discovery & tunnels.
- [`docs/home-api.md`](home-api.md) — `openat2`-confined Home API endpoints and invariants.

