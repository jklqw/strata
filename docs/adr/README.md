# Architecture Decision Records (ADRs)

All architectural decisions established or confirmed during **Phase S0** ([`docs/spike/report.md`](../spike/report.md)):

| ADR | Decision | Status | Spike Evidence |
|---|---|---|---|
| [ADR-0001](0001-oci-runtime-and-isolation.md) | OCI runtime & isolation: `crun` (`runc` compatible) + `userns` primary; `runsc --overlay2=none` optional secondary driver | Accepted | [`host-probe.md`](../spike/host-probe.md), [`runtime-a.md`](../spike/runtime-a.md), [`runtime-b.md`](../spike/runtime-b.md) |
| [ADR-0002](0002-control-plane-direct-oci-vs-wrappers.md) | Direct OCI bundle (`config.json`) + runtime CLI over custom mounts vs containerd/Podman wrappers | Accepted | [`overlay.md`](../spike/overlay.md), [`runtime-a.md`](../spike/runtime-a.md), [`quota.md`](../spike/quota.md) |
| [ADR-0003](0003-overlayfs-uid-mapping-via-idmapped-mounts.md) | OverlayFS UID mapping via kernel idmapped lowerdir (`X-mount.idmap`) + unmapped ID / `0:0` whiteout rules | Accepted | [`host-probe.md`](../spike/host-probe.md), [`runtime-a.md`](../spike/runtime-a.md) |
| [ADR-0004](0004-disk-quota-xfs-prjquota-dual-ids.md) | Disk quota: XFS `prjquota` default with dual per-sandbox IDs (`upper+work` vs `home`), `ext4-prjquota` secondary, `soft-du` dev-only | Accepted | [`quota.md`](../spike/quota.md), [`overlay.md`](../spike/overlay.md) |
| [ADR-0005](0005-checkpoint-per-file-manifest-cdc.md) | Checkpoint format: per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + local `(ino,size,mtime,ctime)` index | Accepted | [`checkpoint.md`](../spike/checkpoint.md) |
| [ADR-0006](0006-checkpoint-cipher-xchacha20-poly1305.md) | Checkpoint cipher: `XChaCha20-Poly1305` default (`AES-256-GCM` selectable), versioned envelope + owner/blob AAD | Accepted | [`checkpoint.md`](../spike/checkpoint.md) |
| [ADR-0007](0007-per-owner-dedupe-and-key-isolation.md) | Per-owner deduplication only via `HKDF-SHA256` subkeys (`k_id`/`k_enc`/`k_man`) + keyed BLAKE2b chunk IDs | Accepted | [`checkpoint.md`](../spike/checkpoint.md) |
| [ADR-0008](0008-home-directory-lifecycle-and-api.md) | Separate bind-mounted Home directory lifecycle, dual quota ID, `openat2` Home API, and signed hooks | Accepted | [`quota.md`](../spike/quota.md), [`runtime-a.md`](../spike/runtime-a.md) |
| [ADR-0009](0009-non-apt-composable-toolchain-layers.md) | Non-apt composable toolchain layers (`/opt/strata/toolchains/<name>`) + base `force-unsafe-io` & `setcap -r` tuning | Accepted | [`overlay.md`](../spike/overlay.md), [`runtime-a.md`](../spike/runtime-a.md), [`runtime-b.md`](../spike/runtime-b.md) |
| [ADR-0010](0010-api-style-rest-sse-websocket-openapi.md) | Control-plane API style: OpenAPI-first REST/JSON + SSE (`Last-Event-ID`) + WebSockets | Accepted | [`AGENTS.md`](../../AGENTS.md) |
| [ADR-0011](0011-l2-isolation-design.md) | Pure L3 routed `/32` P2P veth isolation + dummy `strata0` gateway vs bridged `strata0` | Accepted | [`AGENTS.md`](../../AGENTS.md) §9.6 |
| [ADR-0012](0012-combined-disk-quota-dual-projid.md) | Combined `limits.disk_mb` enforcement via dual project IDs + dynamic elastic rebalancing | Accepted | [`AGENTS.md`](../../AGENTS.md) §9.8 |
| [ADR-0013](0013-blob-format-v2-aad-hardening.md) | Blob format v2 (`STRB v2`) with length-prefixed `key_id` and header-authenticated AAD | Accepted | `S050` (`internal/crypto`) |
| [ADR-0014](0014-manifest-xattr-allowlist.md) | Checkpoint manifest xattr allow-list (`user.*`, `trusted.overlay.opaque`), drop `security.capability`, preserve `07777` modes | Accepted | `S053` (`internal/manifest`) |
| [ADR-0015](0015-restore-staging-quota-and-atomic-swap.md) | Same-FS `projid=0` restore staging, `RENAME_EXCHANGE` swap, pre-label old removal, and stopped precondition | Accepted | `S056` (`internal/restore`) |
| [ADR-0016](0016-clone-checkpoint-reseal.md) | Same-owner sandbox clone via manifest re-seal (`seq=1`), zero data-chunk copy, in-flight GC lock, and cold hydrate start | Accepted | `S061` (`internal/clone`) |
