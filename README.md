# Strata

**Strata** is a single-host Linux sandbox engine that creates many persistent Ubuntu sandboxes from one shared, read-only base image, stores per-sandbox system diffs and `/home/<username>` directories separately, enforces per-sandbox resource limits, reports per-sandbox usage, and backs up state as encrypted, deduplicated checkpoints in a pluggable `BlobStore`.

> **Status:** Active development (Phase S2 — images & layers). See [`docs/images.md`](docs/images.md) and [`.agent/memory/PROGRESS.md`](.agent/memory/PROGRESS.md) for current progress.

## Architecture Overview

```text
 Caller (CLI / External Platform via Appendix A Contract)
        │  REST/JSON + SSE + WebSocket (Unix socket or mTLS TCP)
 ┌──────▼────────────────────────────────────────────────────┐
 │ stratad (root daemon)                                     │
 │  images/layers · sandbox mgr · overlay · runtime · cgroup │
 │  net (bridge/veth/nft/tc) · home api (openat2) · ports    │
 │  checkpoints (CDC + zstd + AEAD) · blobstore · sqlite     │
 └───────────────────────────────────────────────────────────┘
```

## Host Requirements (Target Production)

- Linux host (recommended: Ubuntu 24.04 LTS), kernel >= 6.1
- cgroup v2 unified hierarchy (`memory`, `cpu`, `io`, `pids`, `cpuset`)
- XFS (with `prjquota`) or ext4 project quota volume for `STRATA_DATA_DIR` (recommended on dm-crypt/LUKS)
- OCI runtime (`crun` / `runc` / `runsc`), `nftables`, `iproute2` (`tc`)
- Sized RAM/disk for target sandbox density (evaluated in Phase S0)

## Quick Start *(Target Workflow — Under Construction)*

```bash
# 1. Install dependencies and verify host capabilities
strata doctor
# 2. Prepare data directory and install daemon
# 3. Build base image
strata image build ubuntu-24.04
# 4. Create, start, and enter a sandbox
strata create --owner demo --username alice --name box1
strata start box1
strata shell box1
# 5. Checkpoint and stop
strata checkpoint create box1
strata stop box1
```

## Configuration

Configuration lives in `/etc/strata/config.yaml` and `STRATA_*` environment variables (see [`docs/configuration.md`](docs/configuration.md) and [`config.example.yaml`](config.example.yaml)).

## Operations & Troubleshooting

Operations guides, runbooks (`docs/runbooks/`), and troubleshooting entries will be populated as runtime and checkpoint subsystems land.

## Security Notes

- The daemon runs as root; sandboxes are isolated with user namespaces / gVisor, seccomp, capability bounding sets, cgroups v2, and nftables egress rules.
- Home API file access uses `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`).
- Checkpoints are client-side encrypted with per-owner keys (no cross-tenant deduplication).

## Development

```bash
# Install git hooks (Conventional Commits + gitleaks check)
make hooks

# Run linter, unit tests, and build binaries
make lint test build

# Run vulnerability and secret scans
make vuln secrets
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) for workflow, memory protocol (`.agent/memory/`), and commit plan details.

## License

See [LICENSE](LICENSE).
