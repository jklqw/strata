# Strata Control-Plane API Reference (`OpenAPI 1.0.0`)

The normative machine-readable specification is [`api/openapi.yaml`](../api/openapi.yaml) (`openapi: 3.1.0`, `info.version: 1.0.0`, validated offline by `TestOpenAPISpecValidationOffline` and bi-directionally matched against `stratad` routes by `TestDaemonRoutesMatchOpenAPIContract`).

## Clients

- **Go:** [`pkg/client`](../pkg/client/) (REST, SSE, PTY/tunnel WebSockets, `APIError`, conformance-tested)
- **TypeScript:** [`clients/ts`](../clients/ts/) (`@strata/client` v0.1.0, zero runtime deps, `make gen-clients`)

## Common Conventions

- **Auth:** Unix socket `0660` (`SO_PEERCRED`: root or `strata` group) or TLS TCP (`tls.client_ca` mTLS and/or `bearer_token_file` SHA-256 + `crypto/subtle.ConstantTimeCompare`). Deny by default.
- **Error envelope:** `{ "code": string, "message": string, "details"?: any, "request_id": string }`
- **Rate limits:** Bounded per-client token buckets (`listen.rate_limit_read_*` / `listen.rate_limit_mutate_*`). Exceeded requests return `429 rate_limited` with `Retry-After`. `/healthz` and `/readyz` are exempt.
- **Size caps:** JSON control-plane bodies default to `1 MiB` (`listen.max_request_bytes`); oversize returns `413 payload_too_large`.
- **Audit log:** Every mutating `/v1/` call (`POST`, `PATCH`, `PUT`, `DELETE`) appends a secret-free row to SQLite `audit`.
- **Idempotency:** Supported via `Idempotency-Key` header on `POST` job endpoints.
- **Async jobs:** Long operations return `202 Accepted` with `{ "job_id": "..." }`.

## Endpoints (49 Paths)

### Host, Events, Jobs & Ops
- `GET /healthz`, `GET /readyz`
- `GET /v1/host` (capabilities + reservation/protection checks)
- `GET /v1/events` (SSE stream with `Last-Event-ID` resume)
- `GET /v1/jobs/{id}`, `POST /v1/jobs/{id}:cancel`
- `POST /v1/gc` (dry-run, `--force`, `--purge-unknown`)
- `GET /v1/owners/{owner}/usage`, `GET /v1/sandboxes/{id}/usage`
- `GET /v1/stats`, `GET /v1/sandboxes/{id}/stats`, `GET /v1/sandboxes/{id}/stats/stream` (SSE)
- `GET /v1/sandboxes/{id}/oom`
- *(Optional separate loopback listener `metrics.listen`)* `GET /metrics` (Prometheus text v0.0.4)

### Images & Layers
- `GET /v1/images`, `POST /v1/images:build`, `POST /v1/images:gc`
- `GET /v1/images/{ref}`, `DELETE /v1/images/{ref}`, `POST /v1/images/{ref}:verify`
- `GET /v1/layers`, `GET /v1/layers/{digest}`

### Sandboxes & Lifecycle
- `GET /v1/sandboxes`, `POST /v1/sandboxes`
- `GET /v1/sandboxes/{id}`, `PATCH /v1/sandboxes/{id}`, `DELETE /v1/sandboxes/{id}?purge=true`
- `POST /v1/sandboxes/{id}:start|stop|restart|pause|resume|evict|hydrate|clone|rebase`

### Exec, Terminal, Ports, Logs & Diff
- `POST /v1/sandboxes/{id}/exec` (NDJSON/SSE streamed)
- `GET /v1/sandboxes/{id}/terminal` (WebSocket PTY)
- `GET /v1/sandboxes/{id}/ports`, `GET /v1/sandboxes/{id}/ports/{port}/tunnel` (WebSocket TCP tunnel)
- `GET /v1/sandboxes/{id}/logs` (tail / follow)
- `GET /v1/sandboxes/{id}/quota`
- `GET /v1/sandboxes/{id}/diff`

### Home API (`openat2` jailed)
- `GET /v1/sandboxes/{id}/home/tree`
- `GET|PUT|DELETE /v1/sandboxes/{id}/home/files/{path}`
- `POST /v1/sandboxes/{id}/home:move`
- `GET /v1/sandboxes/{id}/home/events` (SSE)

### Checkpoints
- `GET|POST /v1/sandboxes/{id}/checkpoints`
- `POST /v1/sandboxes/{id}/checkpoints:prune`
- `GET|DELETE /v1/sandboxes/{id}/checkpoints/{cid}`
- `POST /v1/sandboxes/{id}/checkpoints/{cid}:pin|unpin|label|restore`
