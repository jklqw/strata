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

## Commands (Phase S1)

| Command | Description |
|---|---|
| `strata version [--server]` | Prints client version and optionally checks daemon `/healthz`. |
| `strata doctor [--config PATH] [--remote] [--data-dir DIR] [--runtime DRV] [--quota-mode MODE]` | Verifies host kernel (`>= 5.19`/`6.1`), overlay `X-mount.idmap`, cgroups v2, dual-projid XFS `prjquota`, `ip_forward`, `ping_group_range`, AppArmor userns state, runtime tools, and encryption-at-rest warning (exit `5` on failure). |
| `strata host` | Displays host kernel, driver, quota mode, capacity, and capability check summary (`GET /v1/host`). |
| `strata events [--owner ID] [--sandbox ID] [--type PREFIX] [--after SEQ] [--limit N]` | Streams live/resumed SSE events (`GET /v1/events`). |
| `strata completion <bash\|zsh\|fish>` | Outputs shell completion scripts. |

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | General runtime or API error |
| `2` | Invalid CLI usage, unknown command, or invalid flags |
| `3` | Authentication or authorization rejected (`401` / `403`) |
| `4` | Resource not found (`404`) or daemon dependency not ready (`503`) |
| `5` | Host capability check failure (`strata doctor`) |
