# Strata Daemon-Mediated Home API

Strata exposes each sandbox's persistent home directory (`/home/<username>`) exclusively through the `stratad` HTTP API (`/v1/sandboxes/{id}/home/...`, implemented in [`internal/home`](../internal/home/)). Co-located control planes such as Hearth never access host paths (`<data_dir>/sandboxes/<id>/home`) directly.

---

## Security & Hostile-Tree Model

Inside a running sandbox, an untrusted tenant may own the entire `/home/<username>` tree and race against `stratad`. Every Home API operation enforces:

1. **Descriptor-rooted `openat2` confinement:** Every directory traversal, stat, file open, atomic rename, delete, and watch setup opens `<sandboxesDir>/<id>/home` once and resolves relative path segments exclusively via Linux `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` and file-descriptor traversal (`openat`/`mkdirat`/`unlinkat`/`renameat2`/`fchown`/`fchmod`). User-supplied strings are never concatenated onto host paths.
2. **Syscall safety against special files:** Regular file reads/writes open targets with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY` (or `O_RDWR`/`O_WRONLY` only on daemon-owned temp files), followed by `fstat`. FIFOs, Unix domain sockets, block/character device nodes, and symlinks can never block `stratad` and are rejected with HTTP `415` (`unsupported_file_type`), while `GET /home/tree` records them with `unsupported: true` and `unsupported_reason`.
3. **Host UID/GID mapping:** Created directories and files receive the sandbox's mapped host owner (`userns.uid_base + uid`) via `fchown`, with permission bits masked to `0777` (stripping `setuid`, `setgid`, and `sticky` bits). Client-supplied UIDs or host paths are never accepted.
4. **State & cold sandbox handling:** Permitted for `created`, `starting`, `running`, `pausing`, `paused`, `stopping`, and `stopped` sandboxes. Operations on `cold`, `evicting`, or `hydrating` sandboxes fail immediately with HTTP `409` (`code: hydrate_required`), and `deleting`/`deleted` sandboxes return HTTP `409`/`404`.
5. **Quota & resource caps:** Default per-file streaming cap is `128 MiB`, max directory depth is `64`, max recursive delete entries is `10,000`, and `quota.Manager` hooks (`BeforeWrite` / `AfterMutation`) map host `ENOSPC`/`EDQUOT` or `soft-du` exhaustion cleanly to HTTP `507 Insufficient Storage` (`code: disk_quota_exceeded`).

---

## Endpoints

### `GET /v1/sandboxes/{id}/home/tree`

Lists directory entries using deterministic base64url cursor pagination (`sort` by name per directory).

| Query Param | Default | Cap / Rules | Description |
|---|---|---|---|
| `prefix` | `""` | Valid relative path | Optional subdirectory/prefix under `/home/<username>`. |
| `cursor` | `""` | Opaque cursor | Resume pagination from `next_cursor`. |
| `limit` | `200` | `1..1000` | Entries returned per page. |
| `max_depth` | `64` | `1..64` | Maximum directory recursion depth. |
| `recursive` | `true` | boolean | Set `false` to list a single directory level (`max_depth=1`). |

Each `HomeTreeEntry` includes `path`, `type` (`file`, `dir`, `symlink`, `fifo`, `socket`, `char_device`, `block_device`, `other`), `size`, `mode`, `mtime_ns`, `symlink_target` (read via `readlinkat`, **never followed**), `unsupported` / `unsupported_reason`, and hostile filename safety flags without failing the listing:
- `invalid_utf8: true` + lossless `raw_path_b64` when an entry name contains arbitrary non-UTF-8 bytes.
- `contains_newline: true` when `\n` or `\r` appears in the name.
- `nfc_nfd_collision: true` when distinct entries in the same directory collide under Unicode NFC canonical normalization.
- Hidden staging files matching `.strata-tmp-*` are automatically excluded.

### `GET /v1/sandboxes/{id}/home/files/{path}`

Streams a regular file in bounded 64 KiB chunks with `Accept-Ranges: bytes`, byte `Range` (`206 Partial Content` / `416 Range Not Satisfiable`), `ETag`, and `If-None-Match` (`304 Not Modified`).

- **Strong-enough ETag choice:** Computed as `"<hex(sha256("strata-home-etag-v1:" + size + ":" + mtime_sec + ":" + mtime_nsec + ":" + ctime_sec + ":" + ctime_nsec + ":" + ino)[:16])>"`. Incorporating inode + size + nanosecond `mtime` + nanosecond `ctime` detects content rewrites, metadata/permission changes, and atomic replacements without leaking raw host inode numbers.
- Returns `415 unsupported_file_type` for symlinks, directories, FIFOs, sockets, and devices, and `413` if a non-range file exceeds `128 MiB`.

### `PUT /v1/sandboxes/{id}/home/files/{path}`

Atomically creates or replaces a regular file via streamed upload into a same-directory temporary file (`.strata-tmp-<hex>`, mode `0600` initially, then `fchown` + `fchmod`) committed via `renameat2`.

- **Query params:** `mode` (octal e.g. `0644`, defaults to `0644`, masked with `0777`), `mkdirs` (boolean, default `true`).
- **Preconditions:** Supports `If-Match` (weak/strong ETag comparison -> `412 Precondition Failed` on mismatch or missing file) and `If-None-Match: *` (atomic kernel `RENAME_NOREPLACE` -> `412` if destination already exists).
- **Crash recovery:** Aborted uploads immediately unlink their `.strata-tmp-*` file via directory FD; on daemon startup, `stratad` calls `CleanupAllTempFiles` across `<sandboxesDir>/*/home` to sweep any orphan staging files left by `kill -9`.

### `DELETE /v1/sandboxes/{id}/home/files/{path}`

Deletes a file, symlink, special file, or empty directory. Recursive deletion requires `?recursive=true` and is bounded to `max_depth=64` and `10,000` entries.

### `POST /v1/sandboxes/{id}/home:move`

Moves or renames an entry inside the home tree (`{from, to, overwrite}` JSON body). When `overwrite` is `false` (default), uses `renameat2(RENAME_NOREPLACE)` so existing targets fail atomically with `409`. Parent destination directories inside home are traversed strictly under `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`.

### `GET /v1/sandboxes/{id}/home/events`

Streams debounced filesystem change notifications over Server-Sent Events (`text/event-stream`):
- Watches home directories recursively with Linux `inotify` pinned via `/proc/self/fd/<dirFD>` (`O_PATH | O_NOFOLLOW`), capped at `4096` watches per subscriber.
- Coalesces burst writes over a `100ms` debounce window into batched `change` events.
- On kernel `IN_Q_OVERFLOW`, watch-limit exhaustion, or slow-subscriber queue overflow (`512` buffered events), emits `event: resync_required` instructing callers to re-list `GET /home/tree`.
