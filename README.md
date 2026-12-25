# Strata

**Strata** is a single-host Linux sandbox engine that creates many persistent Ubuntu sandboxes from one shared, read-only base image, keeps each user's `/home/<username>` separate from the OverlayFS system diff, enforces per-sandbox resource limits, reports usage/stats/metrics, and persists encrypted, deduplicated checkpoints in a pluggable `BlobStore`.

> **Release:** `v0.1.0` (OpenAPI `1.0.0`, Hearth Contract `1.0`). See [`docs/releases/v0.1.0.md`](docs/releases/v0.1.0.md), [`docs/architecture.md`](docs/architecture.md), [`docs/api.md`](docs/api.md), [`docs/cli.md`](docs/cli.md), and [`docs/hearth-contract.md`](docs/hearth-contract.md).

## Architecture Overview

```text
 Caller (strata CLI / @strata/client / Hearth Platform)
        │  REST/JSON + SSE + WebSocket (Unix 0660 SO_PEERCRED or mTLS TCP)
 ┌──────▼─────────────────────────────────────────────────────────────┐
 │ stratad (root daemon, systemd-hardened strata-daemon.slice)        │
 │  api (auth, rate-limit, size-cap, audit) · jobs · events · metrics │
 │  images/layers · sandbox mgr · overlay (idmap) · runtime (crun)    │
 │  cgroup v2 · quota (dual XFS prjquota) · net/nft/tc (L3 /32 veth)  │
 │  home api (openat2) · ports/tunnel · exec/pty · logs               │
 │  stats · idle · sched · abuse · oom · cache (LRU) · gc · usage     │
 │  checkpoints (FastCDC + zstd + STRB v2 AEAD) · sqlite WAL          │
 └──┬─────────────────┬─────────────────────────┬─────────────────────┘
    │ OCI / userns    │ netlink / nft / tc      │ BlobStore / KeyProvider / Hooks
 ┌──▼─────────┐   ┌───▼──────────┐          ┌───▼───────────────────────────┐
 │  sandbox   │   │   strata0    │          │ localfs OR Hearth (Contract A)│
 │  ubuntu    │   │  L3 + NAT    │          └───────────────────────────────┘
 └────────────┘   └──────────────┘
```

## Host Requirements

- Linux host: **Ubuntu 24.04 LTS**, kernel `>= 6.1` (minimum `5.19` for idmapped OverlayFS).
- Unified **cgroup v2** hierarchy (`memory`, `cpu`, `io`, `pids`, `cpuset`).
- **XFS** volume mounted with `prjquota` at `/var/lib/strata` (strongly recommended on `dm-crypt`/LUKS or `fscrypt`).
- Host binaries: `crun` (primary, `runc`-compatible; optional `runsc`), `nftables`, `iproute2` (`tc`, `ip`), `xfs_quota`, `mmdebstrap` (for building images).
- Memory/disk sized for target workload (`host.reserve_mem_mb`, `host.reserve_cpu_millis`, `host.reserve_disk_mb`).

## Quick Start (10 Commands)

```bash
# 1. Install host prerequisites (Ubuntu 24.04 LTS)
sudo apt-get update && sudo apt-get install -y crun nftables iproute2 xfsprogs mmdebstrap
# 2. Build and install Strata (creates group, dirs, 0600 master key, default config, systemd units)
make build && sudo ./deploy/install.sh
# 3. Start stratad and verify host capabilities
sudo systemctl enable --now stratad.service && sudo strata doctor
# 4. Build the Ubuntu 24.04 base image
sudo strata image build ubuntu-24.04
# 5. Create a sandbox
sudo strata create --owner demo --username alice --name box1
# 6. Start the sandbox
sudo strata start box1
# 7. Open an interactive shell (or run a command with `strata exec box1 -- id`)
sudo strata shell box1
# 8. Create a consistent encrypted checkpoint
sudo strata checkpoint create --scope both <sandbox-id>
# 9. Stop the sandbox
sudo strata stop box1
# 10. Remove when no longer needed (pass --purge to delete local state)
sudo strata rm --purge box1
```

## Try It (Local Web Test Console — Dev/Test Only)

```bash
./scripts/dev-console.sh --build-images
./scripts/dev-images.sh status
```

Open the printed `http://127.0.0.1:8088/login?token=...` URL (stop with `./scripts/dev-console.sh stop`). See [`docs/console.md`](docs/console.md). Never expose the console beyond localhost.

## Documentation Map

- **Architecture & ADRs:** [`docs/architecture.md`](docs/architecture.md), [`docs/adr/`](docs/adr/)
- **API & Clients:** [`docs/api.md`](docs/api.md), [`api/openapi.yaml`](api/openapi.yaml) (`v1.0.0`), [`pkg/client/`](pkg/client/), [`clients/ts/`](clients/ts/) (`@strata/client`)
- **CLI Reference:** [`docs/cli.md`](docs/cli.md)
- **Configuration:** [`docs/configuration.md`](docs/configuration.md), [`config.example.yaml`](config.example.yaml)
- **Operations & Runbooks:** [`docs/operations.md`](docs/operations.md), [`docs/observability.md`](docs/observability.md), [`docs/runbooks/`](docs/runbooks/)
  - [Orphaned Mounts](docs/runbooks/orphaned-mounts.md) · [Disk Full](docs/runbooks/disk-full.md) · [Stuck Job](docs/runbooks/stuck-job.md) · [Restore Failed](docs/runbooks/restore-failed.md) · [Abuse Event](docs/runbooks/abuse-event.md) · [Host Reboot](docs/runbooks/host-reboot.md) · [Disaster Recovery](docs/runbooks/disaster-recovery.md)
- **Security & Performance:** [`docs/security.md`](docs/security.md), [`docs/encryption.md`](docs/encryption.md), [`docs/performance.md`](docs/performance.md)
- **Hearth Integration Contract:** [`docs/hearth-contract.md`](docs/hearth-contract.md) (normative v1.0)
- **Release Notes:** [`docs/releases/v0.1.0.md`](docs/releases/v0.1.0.md), [`CHANGELOG.md`](CHANGELOG.md)

## Troubleshooting

1. **`strata doctor` fails `xfs_prjquota` (`prjquota` missing):** Remount `/var/lib/strata` with `-o prjquota` (add `prjquota` to `/etc/fstab`). `btrfs` is intentionally unsupported (ADR-0004).
2. **`crun create: make rootfs private: Permission denied`:** Ensure `STRATA_DATA_DIR` (e.g. `/var/lib/strata`) has mode `0711` so unprivileged userns workers can traverse into `sandboxes/<id>/`.
3. **`crun` not found:** Install `crun` (`apt-get install crun`) or set `runtime.binary` in `config.yaml`.
4. **`cgroups_v2` missing controllers:** Boot with unified cgroup v2 (`systemd.unified_cgroup_hierarchy=1`) and ensure `memory cpu io pids cpuset` are delegated.
5. **HTTP `409 capacity_exceeded` on start/hydrate:** Running memory/CPU limits hit `mem_commit_ratio` (default `0.9`) or `host.reserve_*` headroom. Stop one of the returned same-owner `candidates` or adjust host capacity.
6. **HTTP `409 hydrate_required` on Home API or exec:** The sandbox is `cold` (evicted). Start it (`strata start`) or run `strata hydrate` first.
7. **HTTP `429 rate_limited`:** Client exceeded `listen.rate_limit_read_*` or `listen.rate_limit_mutate_*`. Honor the `Retry-After` header.
8. **HTTP `413 payload_too_large`:** Request JSON body exceeded `listen.max_request_bytes` (default `1 MiB`).
9. **`evict` refused with `409` after `post_stop` hook failure:** By design, Strata never evicts a sandbox until `post_stop` succeeds. Inspect hook delivery status and retry once the webhook endpoint recovers.
10. **Image mount fails with `layer.tampered`:** Layer digest mismatch detected on first mount. Verify with `strata image verify <ref>` and rebuild the affected layer.
11. **Sandbox stopped unexpectedly with OOM:** Inspect `GET /v1/sandboxes/{id}/oom` (or `strata logs`) and raise `limits.memory_mb` if warranted.
12. **Orphaned mounts / netns / veths after crash:** Restart `stratad` to run automatic `Reconcile`; see [`docs/runbooks/orphaned-mounts.md`](docs/runbooks/orphaned-mounts.md).
13. **Stale `strata-console` binary in Lima VM:** Never rebuild `strata-console` on the host while the VM is running (`reverse-sshfs` stale cache). Rebuild inside the VM (`./scripts/dev-console.sh`).

## Development

```bash
make hooks               # Install Conventional Commits + gitleaks git hooks
make lint test build     # Run golangci-lint, go vet, go test -race, and build all 4 binaries
make vuln secrets        # Run govulncheck and gitleaks (+ negative planted-key check)
make gen-clients         # Regenerate clients/ts OpenAPI path table from api/openapi.yaml
(cd clients/ts && npm test)  # Type-check and test @strata/client
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) for workflow, memory protocol (`.agent/memory/`), and commit conventions.

## License

See [LICENSE](LICENSE).
