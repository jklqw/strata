# Strata Performance Benchmarks (`S085`)

All numbers below were measured on `strata-dev` via `TestS085PerfBenchmarksVM` ([`internal/ops/perf_integration_test.go`](../internal/ops/perf_integration_test.go)) on `2026-12-25` with **0 leaked resources** (`testharness.AssertClean`).

## Test Environment

| Property | Value |
|---|---|
| Host OS / VM | Ubuntu 24.04.5 LTS (`strata-dev` Lima KVM VM) |
| Kernel | `6.8.0-147-generic` `x86_64` |
| CPU / RAM | 4 vCPU, 7,935 MiB RAM (no swap) |
| Filesystem | XFS with `prjquota` loopback volume (`/var/lib/strata`) |
| OCI Runtime | `crun 1.14.1` + user namespaces + idmapped OverlayFS |
| Base Image | `ubuntu-24.04@1.0.1` |

## Reproduce

```bash
./scripts/vm.sh exec sudo -E env "PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
  STRATA_ITEST=1 go test -v -count=1 -p 1 -timeout=20m -tags=integration \
  -run TestS085PerfBenchmarksVM ./internal/ops/...
```

## 1. Warm Start Latency (`N = 10`, bare sandbox)

| Metric | Measured | NFR Target (§5.2) | Status |
|---|---|---|---|
| p50 | **89 ms** | — | — |
| p95 | **100 ms** | `≤ 3,000 ms` | **PASS** (30× headroom) |
| p99 | **100 ms** | — | — |
| max | **100 ms** | — | — |

## 2. Checkpoint & Cold Hydrate Throughput (`32 MiB` incompressible random file)

| Operation | Wall Time | Bytes Uploaded | Throughput |
|---|---|---|---|
| Initial checkpoint (`ScopeBoth`) | `38.203 s` | `33,580,570 B` (~32.0 MiB) | `0.84 MiB/s` |
| Incremental checkpoint (`64 KiB` edit) | `6.803 s` | `1,499,843 B` (`4.47%` delta) | — |
| Evict → Cold hydrate | `2.01 s` | — | **`15.92 MiB/s`** |

**Analysis:**
- Incremental FastCDC deduplication uploads only the single modified chunk plus updated manifest metadata (`1.50 MB` for a `64 KiB` edit inside a `32 MiB` file).
- Cold hydrate throughput (`15.92 MiB/s`) is fast and bounded by decryption + decompression + atomic staging writes.
- Initial checkpoint throughput (`0.84 MiB/s`) is the main performance gap to note honestly: the test payload is `os.urandom` (completely incompressible), and `zstd` + per-chunk `fsync` on a loopback XFS image dominate wall time. Real-world compressible source trees and NVMe storage will run significantly faster; parallelizing chunk compression/encryption is a natural post-`v0.1.0` optimization.

## 3. Idle Sandbox Density (`N = 1, 5, 10, 20`)

| `N` (idle sandboxes) | `stratad` `VmHWM` | Host `MemAvailable` Δ | Avg cgroup `memory.current` |
|---|---|---|---|
| `1` | `81,720 kB` | `5 MiB` | `2.02 MiB` |
| `5` | `81,720 kB` | `7 MiB` | `2.00 MiB` |
| `10` | `81,720 kB` | `3 MiB` | `1.99 MiB` |
| `20` | `81,720 kB` | `21 MiB` | **`2.00 MiB`** |

**16 GiB Host Projection (honest bound):**
- Average cgroup memory stays flat at **`2.00 MiB`/sandbox** across `N = 1..20` because all sandboxes share one read-only OverlayFS base layer.
- Even adding a conservative ~`10 MiB`/sandbox for kernel structures (`netns`, `veth`, dentries) on top of the `2.00 MiB` cgroup footprint yields **~1,100+ idle sandboxes** (memory-only, reserving 15% OS headroom on 16 GiB) — far exceeding the NFR §5.2 target of **`≥ 50` idle sandboxes per 16 GiB host** (**PASS**).
- Under the default scheduler limit (`memory_mb` hard limit per sandbox with `mem_commit_ratio = 0.9` and no memory overcommit), maximum *simultaneously running* sandboxes is bounded by the sum of their configured `memory_mb` limits rather than idle RSS.

## 4. Tuning Notes

- Use real NVMe/SSD XFS storage (not loopback) in production to remove double-journal overhead during checkpoint `fsync`s.
- Keep `cache.max_gb > 0` to accelerate repeated cold hydrations.
- Tune `sched.mem_commit_ratio` (`0.9` default) and `host.reserve_mem_mb` to protect OS and daemon headroom.
