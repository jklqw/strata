# Images, Immutable Layers, and Composable Toolchains

Strata runs every sandbox from **one shared read-only Ubuntu base layer** plus zero or more **composable toolchain layers** stacked via OverlayFS (`ADR-0001`, `ADR-0003`, `ADR-0009`). Layers are content-addressed, sealed immutable under real root ownership (`0:0`), and mounted into unprivileged per-sandbox user namespaces via kernel idmapped bind mounts (`X-mount.idmap`) without duplicating rootfs trees on disk or in host page cache.

---

## 1. On-Disk Storage Layout

Under `STRATA_DATA_DIR` (default `/var/lib/strata`, XFS with `prjquota`):

```text
layers/<sha256>/                mode 0555, root:root
    diff/                       mode 0555, root:root (immutable rootfs subtree)
    meta.json                   mode 0444 (name, version, kind, size, labels, SBOM)
    .sealed                     mode 0444 (seal marker: meta SHA-256 + stat digest)
images/<name>/<version>.json    mode 0644 (manifest: [base_digest, toolchain_digests...])
cache/build/
    index/<cache_key>.json      recipe+binary cache index
    resume/<cache_key>.json     mmdebstrap_done resumability checkpoint
    apt/<suite>-<arch>/         persistent .deb download cache (bind-mounted during build)
    toolchains/<name>/<ver>/    SHA-256 verified upstream toolchain archives
tmp/                            same-filesystem staging workspace for atomic rename
strata.db                       SQLite WAL mirror (`layers` and `images` tables)
```

- Staging lives on the **same filesystem** as `layers/` so publishing `layers/<sha256>/` is an atomic `rename(2)`.
- Image manifests and layers are immutable once published unless `--force` (`ForceRebuild`) is explicitly passed during a build.

---

## 2. Deterministic Tree Digest (`strata-layer-tree-v1`)

Every sealed layer is identified by a 64-character lowercase SHA-256 digest computed deterministically over its staged `diff/` tree (`internal/layers/digest.go`) **after** normalizing ownership to `0:0` and root directory permissions to `0555`:

1. Prefix bytes: `"strata-layer-tree-v1\x00"`
2. Walk `diff/` (`Lstat`, never following symlinks) and sort all entries lexicographically by POSIX relative path (`"."` for `diff/` itself).
3. For each entry, encode length-prefixed/little-endian fields:
   - Relative path (`rel`) and type tag (`dir`, `reg`, `sym`, `chr`, `blk`, `fifo`, `sock`)
   - POSIX mode (`uint32`), `uid` (`uint32`), `gid` (`uint32`)
   - Type payload:
     - `reg`: byte length (`uint64`) + raw SHA-256 digest of file payload (32 bytes)
     - `sym`: literal `readlink` target string
     - `chr` / `blk`: major & minor device numbers (`uint32`, `uint32`)
   - Sorted extended attributes (`Llistxattr` + `Lgetxattr` in ascending attribute-name order, including Linux `security.capability`, `user.*`, etc.)

Because traversal order is strictly sorted and timestamps (`mtime`/`ctime`) are excluded from `strata-layer-tree-v1`, identical file trees built on different machines or timestamps yield the exact same content-addressed layer digest.

---

## 3. Sealing, Verification, and Tamper Refusal

### 3.1 Full Verification (`strata image verify` / `VerifyFull`)
`POST /v1/images/{ref}:verify` (`strata image verify <name[@version]>`) runs `Store.VerifyFull`:
- Checks directory permissions (no `0222` write bits on `layers/<digest>` or `diff/`) and real root ownership (`0:0`).
- Verifies `.sealed` marker and checks `meta.json` SHA-256 against `marker.meta_sha256`.
- Recomputes the full byte-level `strata-layer-tree-v1` digest across every file, symlink, and xattr.
- Refuses with HTTP `409 Conflict` (`layers.ErrTampered` / `layers.ErrUnsealed`) if any mismatch is found.

### 3.2 Cheap First-Mount Verification (`MountVerifier`)
Re-hashing an ~800 MiB Ubuntu base layer on every sandbox boot would violate Strata's `< 3 s` warm-start target. Instead, `MountVerifier` (`internal/layers/verifier.go`, wired via `images.Registry.PrepareMount` and `stratad`) enforces two-tier verification:

1. **First mount of a digest after daemon start** runs `Store.VerifyFast`:
   - Verifies `.sealed` exists (`ErrUnsealed` if missing) and isn't a symlink (`openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`).
   - Verifies `layers/<digest>` and `diff/` are real directories, non-writable (`perm & 0222 == 0`), owned by `0:0`.
   - Verifies `meta.json` SHA-256 matches `marker.meta_sha256`.
   - Walks inodes without reading file payloads to compute **`strata-layer-stat-v1`** (path, type, mode, uid, gid, size, `devMajor`/`devMinor`, `mtime`, `ctime`, symlink target, sorted xattrs) and compares against `marker.stat_digest`, `entry_count`, and `size_bytes`.
   - Concurrent first mounts of the same digest coalesce via in-memory singleflight so `VerifyFast` runs once.
2. **Subsequent mounts in the same daemon process lifetime** hit the in-memory `verified` cache in `O(1)` without re-walking the tree.
3. **Stat-mismatch fallback & tamper refusal:** If structural checks fail (missing `.sealed`, writable mode, owner mismatch, `meta.json` hash mismatch), `MountVerifier` refuses the mount immediately (`ErrTampered` / `ErrUnsealed`). If only `StatDigest`/`EntryCount`/`SizeBytes` differs (such as benign `ctime` updates from hardlinks, backup tools, or defrag), `MountVerifier` falls back to `Store.VerifyFull`: if the full tree SHA-256 digest matches, `.sealed` is refreshed, a warning is logged, and mount proceeds; only if `VerifyFull` also mismatches does `MountVerifier` refuse with `ErrTampered`, skip caching, and publish `layer.tampered` on `/v1/events`.

> Note: Linux updates inode `ctime` even if an attacker truncates/overwrites a file with equal byte count and calls `utimes` to forge `mtime`. Only offline block-device modification can mutate payload bytes without changing `StatDigest`; `strata image verify` (`VerifyFull`) detects even that.

---

## 4. Images, Layer Ordering, and OverlayFS Stacking

- An image manifest (`images/<name>/<version>.json`) pins a semantic version (`name@version`) and an ordered list of digests `[base_digest, toolchain_digest_1, ...]`.
- **Limits & invariants (`internal/images`):**
  - Layer `0` MUST have kind `base`; layers `1..N-1` MUST have kind `toolchain`.
  - Maximum lower layers per sandbox = **`10`** (`images.MaxLayers`), preventing long OverlayFS mount option strings and kernel lookup overhead.
  - Duplicate layer digests in one stack are rejected.
- **OverlayFS mount order:** Toolchains stack above base:
  `lowerdir=<tc_top>/diff:...:<tc_1>/diff:<base>/diff,upperdir=...,workdir=...,redirect_dir=off,metacopy=off,index=off,xino=off`
- **User namespaces (`ADR-0003`):** Layer directories are owned by host `0:0` on disk and mounted read-only via per-sandbox kernel idmapped bind mounts (`X-mount.idmap=0:<uid_base>:65536`) before OverlayFS attaches. Note that `crun` calls `MS_PRIVATE` on `<rootfs>`, requiring ancestor directories above each sandbox rootfs to grant search (`x`) traversal for `uid_base`.

---

## 5. Building Base Images (`ubuntu-24.04`)

Official base recipe: [`images/base/ubuntu-24.04.yaml`](../images/base/ubuntu-24.04.yaml).

- **Build environment:** Image builds run only as root inside an isolated Linux environment (`strata-dev` VM or dedicated build host), never on a developer workstation host.
- **Speed & crash safety on loopback XFS:** `Builder.BuildBase` invokes `mmdebstrap` with `--dpkgopt=force-unsafe-io` (reducing 25-package XFS extraction time significantly vs `17m46s`), bind-mounts a persistent APT `.deb` cache (`--setup-hook`), strips temporary `99mmdebstrap` APT/dpkg drop-ins before sealing, and calls `syncFS()` prior to `Seal()`. Because unsealed stages are discarded on error and never published without `Seal()`, `force-unsafe-io` does not weaken sealed durability.
- **Resumability & SBOM:** Completion of `mmdebstrap` saves a `mmdebstrap_done` resume record under `cache/build/resume/`. Before sealing, `ExtractDpkgSBOM` executes `dpkg-query --admindir=.../var/lib/dpkg -W` to store a full package SBOM (`format: "dpkg-query"`) in `meta.json`.
- **Included configuration (`ubuntu-24.04@1.0.1`):**
  - All 25 section-8 packages (`build-essential`, `git`, `curl`, `wget`, `ca-certificates`, `openssh-client`, `sudo`, `nano`, `vim-tiny`, `tmux`, `htop`, `jq`, `ripgrep`, `unzip`, `zip`, `less`, `locales`, `tzdata`, `procps`, `iproute2`, `iputils-ping`, `dnsutils`, `net-tools`, `python3`, `man-db`) plus `apt`, `gpgv`, and `ubuntu-keyring` so `apt-get update && apt-get install` works inside sandboxes. (Published as `1.0.1` rather than mutating immutable `1.0.0` layers.)
  - Default locale `C.UTF-8`.
  - File capabilities removed from `/usr/bin/ping` (`setcap -r`, verified absent via `Lgetxattr == ENODATA`) so unprivileged user-namespace sandboxes work with `net.ipv4.ping_group_range` (Phase S3).
  - Static PID 1 binary installed at `/sbin/strata-init` (`cmd/strata-init`).
  - `/home` is kept empty in the base image (runtime bind-mounts per-sandbox `home/`).
  - `/etc/hosts` is generated dynamically at container start (required for `sudo` host resolution without NSS warnings).

---

## 6. Composable Non-APT Toolchain Layers (`ADR-0009`)

Toolchain layers live under `images/toolchains/` and **never touch `dpkg`/`apt` state**, allowing any subset of toolchains to compose cleanly in any order over `ubuntu-24.04`:

| Name | Version | Location in Rootfs | Profile Activation | Official Sources (`amd64` + `arm64`) |
|---|---|---|---|---|
| `go` | `1.27.4` | `/opt/strata/toolchains/go` | `/etc/profile.d/strata-go.sh` | `go.dev/dl/?mode=json&include=all` |
| `node-lts` | `24.22.3` | `/opt/strata/toolchains/node-lts` | `/etc/profile.d/strata-node-lts.sh` | `nodejs.org/dist/latest-krypton/SHASUMS256.txt` |
| `python-3.12` | `3.12.16` + `uv 0.13.10` | `/opt/strata/toolchains/python-3.12` | `/etc/profile.d/strata-python-3.12.sh` | `astral-sh/python-build-standalone` + `astral-sh/uv` |
| `jdk-21` | `21.0.13+1.2` | `/opt/strata/toolchains/jdk-21` | `/etc/profile.d/strata-jdk-21.sh` | Eclipse Temurin (`adoptium/temurin21-binaries`) |
| `rust` | `1.100.1` | `/opt/strata/toolchains/rust` | `/etc/profile.d/strata-rust.sh` | `static.rust-lang.org/dist/channel-rust-stable.toml` |

### Toolchain Builder Guarantees (`internal/imagebuild/toolchain.go`)
1. **Transport & integrity:** Requires `https://` URLs, refuses redirects to non-HTTPS URLs, requires documented `sha256_source` in the recipe, enforces a 2 GiB archive cap, and verifies SHA-256 before extraction (`ErrChecksumMismatch`).
2. **Strict subtree confinement:** Before sealing, `validateToolchainLayerTree` rejects (`ErrToolchainViolation`) any file or directory outside `/opt/strata/toolchains/<name>/` and `/etc/profile.d/strata-<name>.sh`, forbids `/etc/environment`, `/var/lib/dpkg`, `/usr/*` writes, and rejects symlinks whose cleaned target escapes `/opt/strata/toolchains/<name>`.
3. **Composition note:** Login shells (`/bin/bash -lc ...`) automatically source `/etc/profile` and `/etc/profile.d/strata-*.sh` (with toolchain `bin/` prepended ahead of `/usr/bin`). Runtimes such as `java` and `rustc` inspect `/proc/self/exe` and require `/proc` mounted in the container environment.

---

## 7. CLI & API Reference

Build, inspect, verify, and prune images using `strata image` (via `stratad` Unix socket or mTLS API; see [`docs/cli.md`](cli.md) and [`api/openapi.yaml`](../api/openapi.yaml)):

```bash
# Build base image (and register manifest) inside dev VM
strata image build --recipe images/base/ubuntu-24.04.yaml

# Build a composable toolchain layer
strata image build --recipe images/toolchains/go.yaml --no-register

# List registered images and sealed layers
strata image ls
strata image layers

# Inspect aggregated layers and dpkg SBOM
strata image inspect --sbom ubuntu-24.04@1.0.1

# Run full byte-level SHA-256 verification of every layer
strata image verify ubuntu-24.04@1.0.1

# Explicit cleanup only (never automatic; blocked while referenced)
strata image rm ubuntu-24.04@1.0.1
strata image gc
```

- `strata image rm` refuses (`409 Conflict` / `images.ErrInUse`) if any active sandbox references the image.
- `strata image gc` and `layers.Store.Delete` NEVER run automatically and refuse to delete any layer referenced by an image manifest or `keepDigests`.
