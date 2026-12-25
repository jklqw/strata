# Strata CLI (`strata`) Reference

`strata` talks to `stratad` over `/run/strata/strata.sock` by default (`--host` or `STRATA_HOST` overrides with another `unix:///path` or `https://host:port` mTLS/bearer endpoint).

## Global Flags

| Flag | Env Var | Default | Description |
|---|---|---|---|
| `--host <url>` | `STRATA_HOST` | `unix:///run/strata/strata.sock` | Daemon Unix socket or TCP/TLS endpoint. |
| `-o, --output <fmt>` | — | `table` | Output format (`table` or `json`). |
| `--ca <path>` | `STRATA_TLS_CA` | `""` | Server CA certificate PEM path. |
| `--cert <path>` | `STRATA_TLS_CERT` | `""` | mTLS client certificate PEM path. |
| `--key <path>` | `STRATA_TLS_KEY` | `""` | mTLS client private key PEM path. |
| `--token-file <path>` | `STRATA_TOKEN_FILE` | `""` | Bearer token file path for TLS TCP auth. |

## Commands (Phase S1–S2)

See [`docs/images.md`](images.md) for base image recipes, composable toolchains, layer digest verification, and garbage-collection behavior.

| Command | Description |
|---|---|
| `strata version [--server]` | Prints client version and optionally checks daemon `/healthz`. |
| `strata doctor [--config PATH] [--remote] [--data-dir DIR] [--runtime DRV] [--quota-mode MODE]` | Verifies host kernel (`>= 5.19`/`6.1`), overlay `X-mount.idmap`, cgroups v2, dual-projid XFS `prjquota`, `ip_forward`, `ping_group_range`, AppArmor userns state, runtime tools, keys provider usability (`0600` master key or HTTP `/v1/keys:derive`), and encryption-at-rest warning (exit `5` on failure). |
| `strata host` | Displays host kernel, driver, quota mode, capacity, and capability check summary (`GET /v1/host`). |
| `strata events [--owner ID] [--sandbox ID] [--type PREFIX] [--after SEQ] [--limit N]` | Streams live/resumed SSE events (`GET /v1/events`). |
| `strata image build [--recipe PATH] [--force] [--no-register] [--wait=true\|false] [<name\|path>]` | Queues (and by default waits for) an immutable image build from a recipe (`POST /v1/images:build`). |
| `strata image ls` | Lists registered image manifests (`GET /v1/images`). |
| `strata image inspect [--sbom] [--limit N] <name[@version]>` | Shows image metadata, stacked layers, and dpkg/toolchain SBOMs (`GET /v1/images/{ref}`). |
| `strata image verify <name[@version]>` | Runs full byte-level SHA-256 verification of all image layers (`POST /v1/images/{ref}:verify`). |
| `strata image rm <name[@version]>` | Removes an image manifest if no active sandbox uses it (`DELETE /v1/images/{ref}`). |
| `strata image gc` | Garbage-collects unreferenced immutable layers (`POST /v1/images:gc`). |
| `strata image layers` | Lists sealed layers in the content-addressed layer store (`GET /v1/layers`). |
| `strata completion <bash\|zsh\|fish>` | Outputs shell completion scripts covering host, image, and sandbox commands. |

## Sandbox Commands (Phase S3)

See [`docs/runtime.md`](runtime.md), [`docs/networking.md`](networking.md), [`docs/home-api.md`](home-api.md), and [`docs/security.md`](security.md) for lifecycle, resource limits, PTY terminal, Home API, tunneling, and isolation semantics.

| Command | Description |
|---|---|
| `strata create --owner ID --name NAME --username USER [flags]` | Creates a sandbox (`--uid`, `--image`, `--toolchain`, `--memory-mb`, `--cpu-millis`, `--cpu-burst-millis`, `--pids`, `--disk-mb`, `--net-egress-kbps`, `--stop-after-s`, `--freeze-after-s`, `--evict-after-s`, `--env K=V`, `--hook-pre-start URL`, `--hook-post-stop URL`, `--hook-secret-ref REF`, `--keep-alive`, `--start`). |
| `strata ls [--owner ID]` | Lists sandboxes in table or JSON (`list` alias; `GET /v1/sandboxes`). |
| `strata inspect <id>` | Displays sandbox spec, state, IP, allocated IDs, and resource limits (`GET /v1/sandboxes/{id}`). |
| `strata start\|stop\|restart\|pause\|resume\|hydrate <id>` | Transitions sandbox runtime/cgroup state (`hydrate` warms a cold sandbox without starting it). |
| `strata evict [--no-checkpoint] <id>` | Evicts a stopped warm sandbox to cold storage after creating/verifying durable system and home checkpoints. |
| `strata clone <src-id> --name NAME [--checkpoint ID] [--no-home] [--no-system] [--wait]` | Clones a same-owner sandbox from its latest or specified checkpoint by re-sealing manifests into a new cold sandbox (`POST /v1/sandboxes/{id}:clone`). |
| `strata diff [--home] [--against base\|latest\|checkpoint:ID] [--to now\|latest\|checkpoint:ID] [--prefix P] [--change K] [--cursor C] [--limit N] [--summary] [--force-rehash] <id>` | Computes a streaming sorted diff without exposing file contents (`GET /v1/sandboxes/{id}/diff`). |
| `strata rebase --to-image IMG [--name N] [--checkpoint ID] [--no-home] [--allow-etc P]... [--apply] [--wait] <id>` | **EXPERIMENTAL.** Dry-run plan (default) or clone-based rebase onto a newer image version (`POST /v1/sandboxes/{id}:rebase`; requires `experimental.rebase: true`). |
| `strata shell [--user U] [--cwd DIR] [--session ID] [--cols N] [--rows N] [--grace S] <id> [cmd...]` | Opens or resumes an interactive WebSocket PTY terminal (`golang.org/x/term` raw mode + `SIGWINCH` resize forwarding). |
| `strata exec [--user U] [--cwd DIR] [--timeout S] [--env K=V]... <id> -- <cmd...>` | Executes argv directly (no shell string) with streamed stdout/stderr and preserves the sandbox process exit code. |
| `strata ports <id>` | Discovers listening TCP/TCP6 ports inside the sandbox network namespace (`GET /v1/sandboxes/{id}/ports`). |
| `strata logs [--tail N] [--since SPEC] [-f\|--follow] <id>` | Queries or streams redacted sandbox console logs (`GET /v1/sandboxes/{id}/logs`). |
| `strata rm [--purge] <id>` | Soft-deletes a sandbox (`delete` alias), or hard-purges directories and releases IP/userns/quota IDs (`--purge`). |
| `strata checkpoint create [--scope system\|home\|both] [--mode live\|consistent] [--label L] [--force-rehash] [--full-verify] [--exclude P]... [--wait] <sandbox-id>` | Creates encrypted, deduplicated checkpoint(s) (`POST /v1/sandboxes/{id}/checkpoints`). |
| `strata checkpoint ls [--scope system\|home] <sandbox-id>` | Lists committed checkpoints for a sandbox (`GET /v1/sandboxes/{id}/checkpoints`). |
| `strata checkpoint inspect <sandbox-id> <checkpoint-id>` | Displays checkpoint manifest digest, sequence number, tree summary hash, and storage metrics (`GET /v1/sandboxes/{id}/checkpoints/{cid}`). |
| `strata checkpoint restore [--force] [--actor A] [--wait] <sandbox-id> <checkpoint-id>` | Restores or hydrates a stopped/cold sandbox from a verified checkpoint using atomic swap (`POST /v1/sandboxes/{id}/checkpoints/{cid}:restore`). |
| `strata checkpoint rm [--force] <sandbox-id> <checkpoint-id>` | Deletes checkpoint metadata and decrements chunk references (`--force` required for pinned/labeled checkpoints; `DELETE /v1/sandboxes/{id}/checkpoints/{cid}`). |
| `strata checkpoint pin\|unpin <sandbox-id> <checkpoint-id>` | Pins or unpins a checkpoint so automatic retention never prunes it (`POST .../{cid}:pin\|:unpin`). |
| `strata checkpoint label [--clear] <sandbox-id> <checkpoint-id> [label]` | Sets or clears a checkpoint label (`POST .../{cid}:label`). |
| `strata checkpoint prune <sandbox-id>` | Applies the sandbox `checkpoint_policy` retention rules immediately (`POST .../checkpoints:prune`). |
| `strata gc [--dry-run] [--owner ID] [--force] [--purge-unknown]` | Runs two-pass tombstone mark-and-sweep chunk GC across owners (`POST /v1/gc`; `--purge-unknown` requires `--force` and deletes unknown-provenance blobs observed >= 7 days). |
| `strata usage [--owner ID] [<sandbox-id>]` | Reports per-owner or per-sandbox storage usage excluding shared base layers (`GET /v1/owners/{owner}/usage`, `GET /v1/sandboxes/{id}/usage`). |
| `strata stats [--owner ID] [-w] [-o json\|table] [<sandbox-id>]` | Reports live per-sandbox resource stats (`GET /v1/stats`, `GET /v1/sandboxes/{id}/stats`); `-w` polls every 5s. |

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | General runtime or API error |
| `2` | Invalid CLI usage, unknown command, or invalid flags |
| `3` | Authentication or authorization rejected (`401` / `403`) |
| `4` | Resource not found (`404`) or daemon dependency not ready (`503`) |
| `5` | Host capability check failure (`strata doctor`) |
