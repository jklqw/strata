# Checkpoints, Restore, GC, Clone, and Diff

Strata captures per-sandbox **System Diff** (`upper/`, separated into `scope=system`) and **Home** (`/home/<username>`, `scope=home`) as content-defined-chunked, `zstd`-compressed, AEAD-encrypted blobs (`XChaCha20-Poly1305` default or `AES-256-GCM`) with per-owner key isolation (`ADR-0007`) and lossless raw byte manifests (`ADR-0014`).

## Encrypted Manifest & Snapshot Index

- Streams strictly in canonical `bytes.Compare` byte-path order so manifests can be verified, restored, cloned, and diffed with bounded memory.
- Uses five local SQLite trust anchors `(dev, ino, size, mtime_ns, ctime_ns)` in `snapshot_file_index` to avoid re-hashing unchanged files; modifying `ctime` or `ino` or `size` forces a re-hash (mtime alone is never trusted).
- Root records authenticate `sandbox_id`, `owner_id`, `kind`, `seq`, `parent_manifest_hash`, `tree_summary_hash`, and `chunks`. Rollback protection prevents a hostile store from substituting stale/forged manifests while allowing explicit restore to any committed DB checkpoint (`--force` overrides fork/watermark rejections with an audit record).
- **UID/GID Namespace Bounds & Setuid/Setgid/Sticky Policy:** Every entry's unmapped `UID` and `GID` MUST satisfy `0 <= id < userns_size` (`65536` by default, taken from `userns.pool.size`). Manifest decode/validation, restore (`manifest.MapHostIDs` checked `uint64` arithmetic preventing `uint32` wrap-around and `(uid_t)-1`), clone re-seal, and the diff API all reject out-of-range IDs as corrupt/invalid without touching the filesystem; the live snapshot scanner emits a `checkpoint.anomaly` event (`uid_out_of_range`) and skips out-of-range entries. Special mode bits (`0o4000` setuid, `0o2000` setgid, `0o1000` sticky) are preserved strictly for validated in-namespace IDs (which map into non-root host subordinate IDs `>= uid_base`) and never applied for out-of-range IDs.

## Diff API (`GET /v1/sandboxes/{id}/diff`, `strata diff`)

`diff` compares a sandbox's `system` diff or `home` directory across `(base, checkpoint:<id>, latest, now)` using a lock-free two-way streaming merge in canonical `bytes.Compare` order:

- **Streaming memory bound:** Neither side materializes all paths into maps; only active directory/subtree stack frames, a bounded top-N change heap (`Summary.TopChanges`), and the requested page (`MaxPageLimit = 2000`) stay in memory.
- **System Diff vs Base (`kind=system&against=base`):**
  - Base layers `[base, ...toolchains]` are k-way merged in precedence order (highest toolchain layer wins, lower `.wh.*` whiteouts and `trusted.overlay.opaque="y"` dirs suppress shadowed lower paths, default checkpoint excludes applied consistently).
  - An overlay `KindWhiteout` entry means the shadowed base entry is `deleted` (and if it shadows a base directory, its base descendants are emitted as `deleted` too; whiteouts compare by kind rather than host UID).
  - An upper entry shadowing a base path at the same path compares content and metadata (`modified` if content/size/target/opaque changed, `type_changed` if node kind changed, `metadata` if only mode/UID/GID/mtime/xattrs changed). Base file payloads are opened (`openat2`) and hashed **only** when path, kind (`file`), and size collide with an upper file.
  - Upper entries absent from base are `added`.
  - Upper directories with `Opaque: true` (or directories replaced by a non-directory) replace the base directory subtree: base descendants under `dir/` are emitted as `deleted`, and upper children are `added` (or `modified` if an identical relative path exists inside both).
- **Home vs Base (`kind=home&against=base`):** Base `/home` is empty, so all files in `home/` are `added`.
- **Snapshot & Checkpoint comparisons (`against=checkpoint:<id>|latest` with `to=now|checkpoint:<id>|latest`):** Compares entries path-by-path using extent/chunk equality, logical size + hole ranges for sparse files, symlink/hardlink targets, and unmapped UIDs/GIDs (`uid_base` removed). Live `now` scans use `snapshot.Scan` with `SkipSealing: true` and the 5-anchor `snapshot_file_index`, never returning file contents.
- **Cold sandboxes & consistency:** `to=checkpoint:<id>` works on `cold` sandboxes without hydrating; `to=now` requires a warm sandbox (`409` if cold) and works on live running/paused sandboxes (`consistent=false` with a `consistency_note`).
- **Path encoding & tamper-proof cursors:** `raw_path_b64` is ALWAYS set in `EntryDiff`; `path` is populated iff raw path bytes are valid UTF-8 and omitted otherwise. `next_cursor` is HMAC-SHA256 authenticated and bound to `(sandbox_id, kind, against, to, prefix, change)` so tampering or cross-query cursor reuse fails with `400 Bad Request`.

## Package Manifest & Rebase (Experimental)

### Checkpoint Package Manifest
`system` checkpoints extract an untrusted-safe package inventory strictly inside the encrypted `manifest.Root` (`no plaintext side channel`), read via rooted `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` + `O_NONBLOCK|O_NOFOLLOW|O_NOCTTY` from `upper/` merged over the base image layers (without spawning guest shells):
- `packages`: validated installed packages (`dpkg/status`) with versions & arch.
- `manual_packages`: packages not marked `Auto-Installed: 1` in `var/lib/apt/extended_states` (matching `apt-mark showmanual`).
- `apt_sources` and `apt_keyrings`: relative names and SHA-256 hashes only (never file contents or credentials).
- `image`, `image_name`, `image_version`, `base_image_digest`, `layer_digests`, `toolchains`, and `base_sbom_digest`.
- Exposed through `GET /v1/sandboxes/{id}/checkpoints/{cid}` and `strata checkpoint inspect`.

### Experimental Rebase (`experimental.rebase`, `POST /v1/sandboxes/{id}:rebase`, `strata rebase`)
Rebase is **EXPERIMENTAL** and **disabled by default** (`experimental.rebase: false`). It **never** mutates the original sandbox or swaps base layers underneath a live `upper/`:
1. **Always creates a new sandbox** from verified checkpoints (dry-run by default; `--apply` executes).
2. **Dpkg database isolation:** Because OverlayFS `upper/var/lib/dpkg/status` shadows the new base image's dpkg database, rebase **excludes** `var/lib/dpkg/*`, `var/lib/apt/*`, and `var/cache/apt/*` from the re-sealed system upper manifest so the new sandbox inherits the target image's package database, then replays missing `manual_packages` via non-interactive `apt-get install` (`argv`-only, timeout-capped).
3. **Explicit `/etc` allow-list:** User changes under `/etc` are **not** carried over automatically (`etc_allow_list` defaults to empty; security-sensitive paths like `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/apt` cannot be allow-listed). Every omitted `/etc` path is listed explicitly in `etc_not_carried_over` — never silently dropped.
4. **Honest limits & verification:** Custom third-party APT repositories/keys are not re-enabled automatically, non-packaged binaries modified in `/usr` or library ABI shifts can fail replay, and held packages are reported. The new sandbox is marked `ready` only if `dpkg --audit` is empty and `apt-get check` passes; otherwise it is flagged `rebase_failed` with the captured report and `snapshot_file_index` invalidated, leaving the source sandbox completely untouched.

## Garbage Collection & Provenance Safety (`POST /v1/gc`, `strata gc`)

- Only blobs recorded in the daemon's `chunks` provenance table (written by checkpoint, clone, or rebase uploads) become eligible for automatic unreferenced GC after `gc.grace`.
- Store blobs with **no** `chunks` row and no live checkpoint/in-flight reference are classified into `unknown_blobs` (`count`, `bytes`, `sample_ids`), persisted with `first_seen_unknown_at` in `unknown_blobs`, reported in `GCReport`/`OwnerReport` and `gc.completed`/`gc.aborted` events, and **never** deleted by automatic GC or `--force` alone (protecting data after DB backup restores or shared/newer writers).
- Deleting unknown-provenance blobs requires an explicit `unknown_purge: true` (`strata gc --purge-unknown --force`) with `force: true`, a mandatory minimum observation age of **7 days** (`now - first_seen_unknown_at >= 7d`), and an explicit `gc.purge_unknown` audit record.
