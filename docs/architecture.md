# Strata Architecture (`v0.1.0`)

Strata is a single-host Linux container engine designed for dense, isolated, persistent Ubuntu sandboxes backed by a shared read-only base image, dual XFS project quotas, and client-side encrypted deduplicated checkpoints.

## 1. Core Design Decisions (ADRs `0001`–`0016`)

| ADR | Decision |
|---|---|
| `ADR-0001` | Primary runtime: `crun` (`runc`-compatible) + per-sandbox user namespaces; `runsc` optional secondary driver. |
| `ADR-0002` | Direct OCI bundle generation + runtime CLI (no Docker/containerd wrapper). |
| `ADR-0003` | Non-overlapping 65,536-ID host UID/GID slices (`>= 200000`) + `X-mount.idmap` lower layers. |
| `ADR-0004` | XFS project quota (`prjquota`) for production (`soft-du` dev-only fallback). |
| `ADR-0005` | Per-file encrypted JSON manifest with FastCDC chunk lists + SQLite file index. |
| `ADR-0006` | `STRB v2` AEAD: `XChaCha20-Poly1305` default (`AES-256-GCM` selectable with `2^32` cap). |
| `ADR-0007` | Deduplication strictly scoped per owner (no cross-tenant chunk sharing or oracles). |
| `ADR-0008` | `/home/<username>` bind-mounted outside OverlayFS upper, served via `openat2` Home API. |
| `ADR-0009` | Non-apt composable toolchain layers under `/opt/strata/toolchains/<name>`. |
| `ADR-0010` | OpenAPI 3.1 REST/JSON + SSE + WebSocket control-plane API (`v1.0.0`). |
| `ADR-0011` | Pure-L3 `/32` P2P veth networking (`strata0`, host DNS forwarder, `table inet strata`, `tc`). |
| `ADR-0012` | Dual XFS `proj_id` accounting (`upper+work` on `proj_sys`, `home` on `proj_home`). |
| `ADR-0013` | Versioned `STRB v2` binary blob format with length-prefixed AAD binding. |
| `ADR-0014` | Streaming bounded-memory manifest format + monotonic rollback watermarks. |
| `ADR-0015` | Atomic `RENAME_EXCHANGE` restore staging & single-scope cold hydration. |
| `ADR-0016` | Same-owner sandbox clone via manifest re-sealing (zero data-chunk copying). |

## 2. Host Data Layout (`STRATA_DATA_DIR`, default `/var/lib/strata`, mode `0711`)

```text
layers/<sha256>/diff/          immutable sealed layers (mode 0555)
images/<name>/<version>.json   ordered layer digests + labels + SBOM metadata
sandboxes/<id>/
  spec.json  state.json        crash-recovery mirrors of SQLite
  upper/  work/                OverlayFS writable system diff (proj_sys)
  home/                        bind-mounted at /home/<username> (proj_home)
  rootfs/                      merged overlay mountpoint
  bundle/config.json           generated OCI bundle
  etc/{hostname,hosts,resolv.conf}
  logs/                        rotating redacted console capture
cache/chunks/                  owner-isolated LRU cache of encrypted chunks
keys/master.key                local provider key file (0600, optional)
strata.db                      SQLite WAL metadata store (22 forward migrations)
```

## 3. Lock Hierarchy (`docs/runtime.md`)

Strict lock ordering prevents deadlocks and daemon-wide starvation:

```text
lockSandbox(id)  →  OwnerLocks(owner)  →  checkpoint/restore.lockSandbox(id)  →  FSWriterLocks(id)  →  SQLite Tx
```

- **No global lock** is ever held across long operations (`start`, `stop`, `checkpoint`, `evict`, `hydrate`).
- **No per-sandbox lock or SQLite transaction** is held across network I/O (`hooks`, `BlobStore`, `KeyProvider`).
- Background loops (`reconcile`, `idle`, `stats`, `abuse`) use non-blocking `TryLock` / snapshots, panic recovery, and clean context shutdown.

## 4. Pluggable Boundaries (R12)

Strata knows **nothing** about Hearth, Drive, billing, or website users. It depends strictly on:
- `owner_id` (opaque tenant string)
- Numeric resource limits
- `BlobStore` (`localfs` or Appendix A.1 HTTP)
- `KeyProvider` (`local` or Appendix A.2 HTTP)
- Signed lifecycle webhooks (`pre_start` / `post_stop`, Appendix A.3)

See [`docs/hearth-contract.md`](hearth-contract.md) for the normative integration contract.
