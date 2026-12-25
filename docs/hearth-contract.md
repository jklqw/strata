# Hearth ↔ Strata Integration Contract (`v1.0`, Normative)

> **Contract Version:** `1.0` (frozen with Strata `v0.1.0`, OpenAPI `1.0.0`). Changing any endpoint, header, or error semantics below requires a contract version bump and an ADR.

Strata exposes pluggable host boundaries for Hearth (`AGENTS.md` Appendix A.1–A.4) with **zero** Drive, billing, plans, or website coupling inside `stratad`. Verified by the fake-Hearth contract test suite in [`internal/contract/hearth_contract_test.go`](../internal/contract/hearth_contract_test.go).

## 1. BlobStore HTTP Protocol (`A.1` — Strata = Client, Hearth = Server)

Base path: `/v1/blobs`. Required headers on every call:
- `Authorization: Bearer <token>`
- `X-Strata-Owner: <owner_id>`

| Method & Path | Request | Response | Error Semantics |
|---|---|---|---|
| `POST /v1/blobs:check` | `{ "ids": ["<64hex>", ...] }` (≤ 1000) | `200 { "missing": [...] }` | `400` > 1000 IDs |
| `HEAD /v1/blobs/{id}` | — | `200` or `404` | Scoped to `X-Strata-Owner` |
| `GET /v1/blobs/{id}` | — | `200` (`application/octet-stream`) | `404` if missing or owned by another tenant |
| `PUT /v1/blobs/{id}` | opaque encrypted bytes (≤ 16 MiB) | `200`/`201` (idempotent) | `413` too large · `507`/`402` over quota · `409` size mismatch for existing ID |
| `DELETE /v1/blobs/{id}` | — | `204` | Idempotent |
| `GET /v1/blobs?prefix=&cursor=&limit=` | — | `200 { "ids": [...], "next": "..." }` | Used by GC |
| `GET /v1/blobs:usage` | — | `200 { "bytes": N, "count": M }` | Scoped to `X-Strata-Owner` |

Blobs are **already encrypted by Strata (`STRB v2`)**; Hearth MUST namespace strictly by `X-Strata-Owner` and MUST NOT deduplicate across owners.

## 2. KeyProvider HTTP Protocol (`A.2` — Strata = Client, Hearth = Server)

- `POST /v1/keys:derive` over mTLS / bearer token
- Request: `{ "owner_id": "<owner>", "purpose": "owner", "key_version": N|null }`
- Response: `200 { "key_id": "...", "key_version": N, "key": "<base64 32 bytes>" }`
- Strata holds derived keys in memory only, zeroizes after use where practical, and never logs or persists raw key bytes.

## 3. Signed Lifecycle Webhooks (`pre_start` & `post_stop` / `A.3`)

Per-sandbox webhooks are configured via `sandbox.hooks` (`pre_start`, `post_stop`, `secret_ref`):

- **`hooks.secret_ref`:** References a regular, non-symlink file (`0600`, owned by the `stratad` effective UID) inside `hooks.secrets_dir` (default `/etc/strata/hook-secrets`), opened with Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`. Secrets MUST contain at least 16 bytes (max 4096 bytes) and are never stored in SQLite, `spec.json`, logs, audit rows, SSE events, or API error responses.

### HTTP Request Format

`stratad` sends `POST <hook_url>` (`Content-Type: application/json`):

```json
{
  "event": "pre_start",
  "sandbox_id": "sbx_01test",
  "owner_id": "u_alice",
  "name": "dev-box",
  "username": "alice",
  "attempt": 1,
  "delivery_id": "dlv_01test",
  "ts": 1734100000
}
```

Outbound headers:
- `X-Strata-Timestamp`: decimal Unix seconds matching JSON `"ts"` (`"1734100000"`).
- `X-Strata-Signature`: `"sha256=" + lowercase_hex(HMAC-SHA256(secret, "<timestamp>.<raw request body>"))`.
- `X-Strata-Delivery-ID`: unique per-delivery identifier (`delivery_id`) stable across retries of the same delivery for at-least-once receiver deduplication.
- `X-Strata-Event`: `"pre_start"` or `"post_stop"`.

### Receiver Verification & Replay Protection

Hearth receivers SHOULD verify every webhook request in constant time before processing:
1. Parse `X-Strata-Timestamp` and reject if missing or `|now - ts| > 300s` (5 minutes).
2. Recompute `HMAC-SHA256(secret, f"{ts_header}.{raw_body}")` and compare constant-time against `X-Strata-Signature`.
3. Parse JSON body, check `payload["ts"] == int(ts_header)`, and enforce uniqueness on `delivery_id` across at least a 10-minute window (`at-least-once` delivery means retries share the same `delivery_id` with incremented `attempt`).

Example Python verifier:

```python
import hmac, hashlib, json, time

def verify_strata_hook(secret: bytes, headers: dict, raw_body: bytes, seen_ids: set[str]) -> dict:
    ts_str = headers["X-Strata-Timestamp"]
    if abs(int(time.time()) - int(ts_str)) > 300:
        raise ValueError("timestamp outside 5-minute replay window")
    expected = "sha256=" + hmac.new(secret, ts_str.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, headers["X-Strata-Signature"]):
        raise ValueError("invalid signature")
    body = json.loads(raw_body)
    if body["ts"] != int(ts_str):
        raise ValueError("timestamp mismatch")
    if body["delivery_id"] in seen_ids:
        raise ValueError("duplicate delivery_id")
    seen_ids.add(body["delivery_id"])
    return body
```

### Delivery Semantics & Lock Order

- **Response codes & timeouts:** Any `2xx` status counts as success. Non-2xx, connection error, redirect (`3xx`), oversize response (`> hooks.max_response_bytes`), or exceeding `hooks.timeout` (default `120s`, capped at `hooks.max_timeout`) fails the attempt.
- **`pre_start`:** Runs after CAS `origState -> starting` and **before** hydration (when cold) or overlay/cgroup/netns/OCI setup. Failure returns the sandbox cleanly to its prior state (`stopped`, `error`, or `cold`) with zero resource leaks.
- **`post_stop`:** Runs after container termination, unmounts, and teardown complete (`stopped(warm)`). Failure keeps the sandbox `stopped(warm)`, schedules exponential backoff retries (`hooks.backoff_base * 2^(attempt-1)` up to `hooks.max_attempts`), and **blocks `Evict` (`409 Conflict`) until a delivery succeeds**.
- **Lock-free I/O:** Both `pre_start` and `post_stop` record delivery intent in SQLite (`hook_deliveries`), release `Controller.opMu`, `Controller.lockSandbox(id)`, and database transactions, perform the HTTP request, and CAS the outcome back afterward. Slow webhook servers do not stall `GET /v1/sandboxes/{id}`, unrelated sandboxes, or periodic reconcile.

### SSRF Policy & Network Hygiene

- HTTPS (`TLS >= 1.2`) is required by default (`hooks.ca_file` optional); `http://` is permitted only when explicitly listed in `hooks.allow_hosts` or `hooks.allow_cidrs`. URL userinfo and `3xx` redirects are refused, and environment proxy variables are ignored.
- DNS resolution and pre-connect IP verification execute inside a single `DialContext` + `net.Dialer.Control` flow so DNS rebinding cannot pivot between validation and `connect(2)`.
- Default-denied ranges: loopback, RFC1918 private, link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, unspecified, reserved IPv4/IPv6 ranges, IPv4-mapped/6to4/NAT64/Teredo embedded private addresses, the configured sandbox bridge CIDR (`net.cidr`), and host management interface IPs.

## 4. Strata API Consumed by Hearth (`A.4`)

Hearth drives Strata solely through the frozen OpenAPI `1.0.0` API ([`api/openapi.yaml`](../api/openapi.yaml), [`docs/api.md`](api.md)), using either the Go client ([`pkg/client`](../pkg/client/)) or the TypeScript client ([`clients/ts`](../clients/ts/) `@strata/client`).

| Responsibility | Owner |
|---|---|
| Users, plans, billing, Drive UI, IDE, account suspension | **Hearth** |
| Sandbox engine, isolation, resource limits, checkpoints, GC, usage/stats/events | **Strata** |
