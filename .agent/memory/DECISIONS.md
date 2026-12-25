# Strata Decisions Log

Append-only log of architectural and operational decisions. Major architecture decisions also have formal ADRs under `docs/adr/`.

## 2026-11-27 — Branch structure for greenfield repository
- **Context:** Initial repository had a single `master` branch (`744341a`), whereas `AGENTS.md` §1 R8 specifies merging phase branches (`phase/NN-name`) into `main`.
- **Options:** (a) Rename `master` to `main`; (b) Create `main` pointing to `744341a` alongside `master`, and branch `phase/00-spike` from `main`.
- **Choice:** Option (b) — created `main` at `744341a` without rewriting/deleting `master`, and branched `phase/00-spike` from `main`.
- **Consequences:** Preserves existing refs cleanly while strictly following R8 (`phase/00-spike` -> `main --no-ff`).

## 2026-11-27 — Phase S0 Architectural Decisions (`ADR-0001`..`ADR-0010`)
- **Context:** Completed empirical spikes (`S005`–`S010`) inside `strata-dev` (Ubuntu 24.04.5, kernel `6.8.0-147-generic`, XFS `prjquota`).
- **Choices & Links:**
  - `ADR-0001` ([0001-oci-runtime-and-isolation.md](../../docs/adr/0001-oci-runtime-and-isolation.md)): **`crun` (`runc` compatible) + per-sandbox `userns`** as default runtime (`21.7 ms` p50, full `apt`/`sudo` compat); `runsc --overlay2=none --detach` retained behind `Driver` interface with `sudo`/mount caveats documented.
  - `ADR-0002` ([0002-control-plane-direct-oci-vs-wrappers.md](../../docs/adr/0002-control-plane-direct-oci-vs-wrappers.md)): **Direct OCI `config.json` + runtime CLI** over `stratad`-managed OverlayFS mounts (no containerd/Podman wrappers).
  - `ADR-0003` ([0003-overlayfs-uid-mapping-via-idmapped-mounts.md](../../docs/adr/0003-overlayfs-uid-mapping-via-idmapped-mounts.md)): **Kernel idmapped bind mounts (`X-mount.idmap`)** on lower layers + unmapped checkpoint UIDs + explicit `0:0` whiteout handling (`S053`/`S054`/`S056`).
  - `ADR-0004` ([0004-disk-quota-xfs-prjquota-dual-ids.md](../../docs/adr/0004-disk-quota-xfs-prjquota-dual-ids.md)): **XFS `prjquota` default with dual per-sandbox IDs** (`upper+work` sharing `proj_sys` to prevent `EXDEV`, `home` on `proj_home`), `ext4-prjquota` secondary, `soft-du` dev-only.
  - `ADR-0005` ([0005-checkpoint-per-file-manifest-cdc.md](../../docs/adr/0005-checkpoint-per-file-manifest-cdc.md)): **Per-file JSON manifest + FastCDC (`256K/1M/4M`) + `zstd` + local file index** (`78 ms` / `0.10%` 1 GiB delta; race-safe chunker for `S052`).
  - `ADR-0006` ([0006-checkpoint-cipher-xchacha20-poly1305.md](../../docs/adr/0006-checkpoint-cipher-xchacha20-poly1305.md)): **`XChaCha20-Poly1305` default**, `AES-256-GCM` optional, versioned envelope bound to canonical owner+blob AAD.
  - `ADR-0007` ([0007-per-owner-dedupe-and-key-isolation.md](../../docs/adr/0007-per-owner-dedupe-and-key-isolation.md)): **Per-owner deduplication only** via `HKDF-SHA256` subkeys (`k_id`/`k_enc`/`k_man`) and keyed BLAKE2b chunk IDs.
  - `ADR-0008` ([0008-home-directory-lifecycle-and-api.md](../../docs/adr/0008-home-directory-lifecycle-and-api.md)): **Bind-mounted Home outside `upper/`**, separate `proj_home`, daemon-mediated `openat2` Home API, HMAC hooks.
  - `ADR-0009` ([0009-non-apt-composable-toolchain-layers.md](../../docs/adr/0009-non-apt-composable-toolchain-layers.md)): **Non-apt composable toolchains** under `/opt/strata/toolchains/<name>` + `force-unsafe-io` (`S023`) + `setcap -r /usr/bin/ping` (`S025`).
  - `ADR-0010` ([0010-api-style-rest-sse-websocket-openapi.md](../../docs/adr/0010-api-style-rest-sse-websocket-openapi.md)): **OpenAPI-first REST/JSON + SSE + WebSocket** control plane.
- **Consequences & Plan Amendments:** Full decision matrix and scope refinements (`S018, S023, S025, S029–S033, S037, S042, S052–S054, S056, S069`) recorded in [`docs/spike/report.md`](../../docs/spike/report.md).

## 2026-12-04 — ADR-0011: Pure L3 Routed Point-to-Point veth vs Bridged L2 Isolation
- **Context:** Sandbox root holds `CAP_NET_ADMIN`+`CAP_NET_RAW` inside its own `userns`/`netns`, enabling raw Ethernet/ARP/IP spoofing and broadcast floods if placed on a shared L2 bridge.
- **Options:** (a) L2 bridge `strata0` with `isolated` port flag + `nft bridge` rules + `br_netfilter`; (b) Pure L3 routed `/32` peer veths (`st-<id>` host `<->` `eth0` netns) anchored on dummy L3 gateway `strata0` (`10.88.0.1/32`), no shared L2 domain, no `proxy_arp`.
- **Choice (`docs/adr/0011-l2-isolation-design.md`):** Option (b) — pure L3 routed `/32` P2P veths + permanent neighbor pinning + `table inet strata` explicit-priority hooks (`prerouting -150`, `input -10`, `forward -10`, `postrouting 100`) without touching foreign firewall tables.
- **Consequences:** Zero L2 broadcast domain or `br_netfilter` dependency; ARP/MAC/IP spoofing provably contained per veth; utilizes full `10.88.0.0/16` (1 IP per sandbox).

## 2026-12-04 — ADR-0012: Combined Disk Budget via Dual XFS Project IDs & Dynamic Rebalancing
- **Context:** `limits.disk_mb` sets one combined budget $B$ across `upper+work` (`proj_id_sys`) and `home` (`proj_id_home`), while XFS `prjquota` enforces hard limits per project ID (not across pairs), and ADR-0004 mandates distinct IDs to avoid `EXDEV` and keep $O(1)$ usage splits.
- **Options:** (a) Static split (breaks 100% single-tree utilization); (b) single ID across all trees (loses $O(1)$ per-tree accounting); (c) **Dynamic Elastic Rebalancing Controller**.
- **Choice (`docs/adr/0012-combined-disk-quota-dual-projid.md`):** Option (c) — allocate persistent `(proj_id_sys, proj_id_home)` in SQLite until purge; set $h_i = \max(u_i, B - u_{\text{other}})$ (clamped to current usage when $u_{\text{sys}} + u_{\text{home}} \ge B$), plus proportional inode limits $\max(8192, \text{disk\_mb}\times 256)$, rebalanced synchronously on lifecycle/Home/limit operations and every `1s` for active sandboxes.
- **Consequences:** 0 B overshoot for single-tree or sequential writers, 100% budget usable by either tree, transient dual-writer overshoot strictly bounded to one `1s` window before kernel `ENOSPC` clamp, and `quota.disk_threshold` events emitted at 80/95/100%.

## 2026-12-13 — ADR-0013: Blob Format v2 (`STRB v2`) and Header-Authenticated Length-Prefixed AAD
- **Context:** `AGENTS.md` §10.3 drafted `owner_id | chunk_id | version` AAD and fixed header fields, whereas production `KeyProvider` returns variable-length `key_id` strings and unprefixed AAD allows boundary ambiguity (`"a"+"bc"` vs `"ab"+"c"`) and unauthenticated `cipher_id`/`key_id` header bytes.
- **Choice (`docs/adr/0013-blob-format-v2-aad-hardening.md`):** Use format version `2` (`STRB || 0x02 || cipher_id || key_id_len || key_id || nonce || ciphertext || tag`) with canonical 4-byte length-prefixed AAD binding `(domain, owner_id, chunk_id, magic, version, cipher_id, key_id)`, strict parser bounds before allocation, and a `2^32` per-key invocation limit for `aes256gcm`.
- **Consequences:** Legacy spike format v1 is rejected; any header/AAD/cipher tampering fails AEAD authentication; independent test vectors (`libsodium 1.0.22`, `python-cryptography 49.0.0`) committed.

## 2026-12-13 — ADR-0014: Checkpoint Manifest Extended Attribute Allow-List and Mode Policy
- **Context:** Guest workloads inside `upper/`/`home/` can attach arbitrary xattrs (`security.*`, `system.*`, `trusted.*`) and `setuid`/`setgid` mode bits.
- **Choice (`docs/adr/0014-manifest-xattr-allowlist.md`):** Keep `user.*`; preserve `trusted.overlay.opaque="y"` on directories via `Entry.Opaque` (drop other `trusted.overlay.*` because `redirect_dir=off,metacopy=off,index=off,xino=off` prevents them); drop and log `security.capability` (userns VFS rev3 caps); drop all other xattrs; preserve `07777` permission bits within `userns`.
- **Consequences:** Hostile manifests carrying disallowed xattrs fail hard on decode; guest `sudo` (`04755`) stays functional inside `userns` without host privilege escalation.

## 2026-12-13 — ADR-0015: Same-FS Restore Staging, XFS Project Quota Avoidance & Atomic Swap
- **Context:** Restoring a sandbox already consuming >50% (e.g., 60%) of its `limits.disk_mb` quota requires temporary double storage without triggering `EDQUOT`, atomic replacement without `EXDEV` or missing-dir windows, and userns-safe permissions.
- **Choice (`docs/adr/0015-restore-staging-quota-and-atomic-swap.md`):** Stage in `<sbDir>/.restore-stage-<scope>-<tok>` with explicit `projid=0` (clearing `FS_XFLAG_PROJINHERIT`), validate physical allocated extent bytes against `limits.disk_mb`, swap atomically via `unix.Renameat2(..., RENAME_EXCHANGE)` (or `RENAME_NOREPLACE` for cold hydrate), remove the swapped-out old tree *first* (dropping project usage to 0) before calling `quota.Manager.EnsureSandbox`, require `stopped` or `cold` state for both `system` and `home`, and preserve `0o7777` POSIX modes on userns-mapped entries while keeping `0/0` whiteouts host-owned `0:0` at `0o644`.
- **Consequences:** Restores at 60%+ disk budget succeed without double-space `EDQUOT`, failures leave live `upper/`/`home/` untouched, and startup `restore.Service.Reconcile` cleans interrupted staging or post-swap relabels cleanly.



## 2026-12-13 — `S060` Lock-free signed webhooks & single-step SSRF validation
- **Context:** Webhook `pre_start` / `post_stop` HTTP calls to untrusted caller URLs can stall or target localhost/cloud metadata/DNS-rebind; eviction must stay blocked while `post_stop` fails (`A.3`, `§13.2`).
- **Choice:** Record durable intent in `hook_deliveries` (`0016_hooks.sql`), release `Controller.opMu`, `Controller.lockSandbox(id)`, and SQLite Tx before HTTP I/O (`activePreStarts` protects in-flight `StateStarting` from periodic `Reconcile`), resolve DNS + verify every IP (incl. IPv4-mapped, 6to4, NAT64, Teredo, bridge CIDRs, host interface IPs) atomically in `DialContext` + `net.Dialer.Control`, load `0600` `secret_ref` via `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)`. See `docs/hearth-contract.md`.

## 2026-12-13 — `S061` Same-owner checkpoint clone via manifest re-seal (`ADR-0016`)
- **Context:** `manifest.Root` binds `sandbox_id` and rollback watermarks are keyed per `(sandbox_id, kind)`.
- **Choice:** Stream entries into a fresh `seq = 1`, empty `parent_manifest_hash`, `cloned_from` manifest bound to `<clone_id>` without copying CDC data chunks, holding `OwnerLocks.RLockOwner` + temporary `checkpoint_references` + `inflight_run_chunks` until single-Tx commit into `StateCold`; use fast side-effect-free `host.ProbeResources` for clone admission checks. See `docs/adr/0016-clone-checkpoint-reseal.md`.
