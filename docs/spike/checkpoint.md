# Checkpoint, CDC, Compression & Encryption Prototype (`S010`)

> **Date:** 2026-11-27
> **Producer:** [`spikes/s010-checkpoint/main.go`](../../spikes/s010-checkpoint/main.go) · [`spikes/s010-checkpoint/main_test.go`](../../spikes/s010-checkpoint/main_test.go) · **Raw output:** [`docs/spike/raw/s010-checkpoint.txt`](raw/s010-checkpoint.txt)
> **Environment:** `strata-dev` VM (Ubuntu 24.04.5 LTS, kernel `6.8.0-147-generic`, `/var/lib/strata` XFS, Go `1.27.4`)
> **Cryptography & Encoding Stack:**
> - **Key Derivation (ADR-0007 / per-owner isolation):** `HKDF-SHA256(master, owner_id, "strata:v1:<purpose>:<key_id>")` -> distinct `k_id` (32 B keyed BLAKE2b-256 chunk ID key), `k_enc` (32 B chunk AEAD key), `k_man` (32 B manifest AEAD key)
> - **Chunker:** `fastcdc-go v0.2.0` (`min=256 KiB`, `avg=1024 KiB`, `max=4096 KiB`)
> - **Compression:** `klauspost/compress/zstd` (`SpeedDefault`, skipped if compressed len >= raw len)
> - **AEAD Cipher (ADR-0006):** `XChaCha20-Poly1305` (24-byte random nonce per sealed blob) with versioned 28-byte envelope (`"STCK" || v1 || flags || key_id[16] || nonce[24] || ciphertext`) bound to canonical AAD (`"strata:v1:" || owner_id || ":" || blob_id`)

## Executive Summary

1. **Per-File Manifest + CDC + Local Index Is Proven (ADR-0005 / ADR-0006 / ADR-0007):**
   - Full round-trip equality (`PASS`) achieved across regular files, UTF-8/emoji paths, `user.strata.tag` extended attributes, `trusted.overlay.opaque="y"` opaque directories, `0/0` char whiteout nodes, hardlinks (`dev,ino` deduplication), relative symlinks, sparse `64 MiB` holes (`8,192 B` allocated before and after restore), and unmapped container UID/GID restoration.
2. **Incremental Checkpoint Cost on a `1 GiB` (`1,073,741,824 B`) Tree:**
   - **Full Checkpoint #1:** `64` files -> `832` CDC data chunks + `1` encrypted manifest (`833` blobs), uploaded `872,546,214 B` (`832.1 MiB`), elapsed **`21.209 s`** (`48.3 MiB/s` end-to-end including FastCDC, BLAKE2b, zstd, XChaCha20-Poly1305, and disk writes on loopback XFS).
   - **Incremental Checkpoint #2 (after `4 KiB` overwrite inside `16 MiB` `pack-017.bin` + `15 B` new file `small-added.txt`):**
     - Local `(ino, size, mtime_ns, ctime_ns)` index skipped **`63 / 65` unchanged files (`0` reads)**.
     - FastCDC re-chunked `pack-017.bin` (`16 MiB`), matched **`12 / 13` unchanged chunks** via `k_id`-keyed BLAKE2b-256, and uploaded only **`3` new blobs** (the single mutated CDC chunk + `small-added.txt` + updated encrypted manifest) = **`1,078,628 B` (`1.03 MiB`, `0.10%` of tree size)** in **`78 ms`** (**`272x` speedup** vs full checkpoint).
   - **Restore verification (`ckpt2_restore_verify=PASS`):** Restored mutated `1 GiB` tree compared entry-for-entry and SHA-256 byte-for-byte against live mutated source (`65 / 65` entries identical).
3. **Important Findings for Phase S4 Implementation (`S052`–`S056`):**
   - **`0/0` Whiteout UID/GID Normalization (`S007` confirmation):** OverlayFS creates `0/0` char whiteouts owned by host `0:0` even in an idmapped `uid_base` upper. `CreateCheckpoint` explicitly zeroes UID/GID (`0:0`) on `KindWhiteout`, and `RestoreCheckpoint` skips `lchown(uid_base)` on whiteouts (`mknod S_IFCHR 0` as host root).
   - **`fastcdc-go v0.2.0` Global Table Mutation (`S052` caveat):** `fastcdc.NewChunker()` initializes/writes package-level state in `v0.2.0` when options differ from defaults; `S052` (`internal/chunker`) should implement or wrap a pure, allocation-free, goroutine-safe FastCDC chunker so concurrent per-sandbox workers never race under `go test -race`.
   - **Cross-Owner AAD & Tamper Isolation (`S050`/`S065`):** Negative unit tests verify that opening a valid encrypted blob with a different `owner_id` AAD or modifying any ciphertext byte fails AEAD authentication (`chacha20poly1305: message authentication failed`).

## Feature Round-Trip Matrix

| Feature Tested (`src-fixtures` -> encrypted store -> `dst-fixtures`) | Verified On XFS (`root`) | Restored Check |
|---|---|---|
| Regular files & modes (`0644`, `0640`, `0600`) + `mtime` | `etc/hosts`, `logs-sample.jsonl` | SHA-256 + mode + `mtime_ns` exact match |
| Non-ASCII / Unicode directories & filenames + `user.*` xattrs | `dir-λ/nested/café-résumé-日本語-🚀.txt` + `user.strata.tag=utf8-xattr` | UTF-8 path + hex xattr value exact match |
| Hardlinks (`nlink=2`) | `etc/original.conf` <-> `etc/linked.conf` | First path serialized as `file`; second as `hardlink` pointing to target (`st.Ino` shared on restore) |
| Symlinks | `etc/symlink.conf -> original.conf` | `readlink` target preserved without dereferencing |
| Sparse file (`64 MiB` logical, 2 non-zero 4 KiB blocks) | `var-sparse.img` (`Size=67,108,864`, `src_alloc=8,192 B`) | `dst_alloc_bytes=8,192 B` (`WriteAt` skipping zero 4 KiB blocks + `Truncate`) |
| Compressible log payload (`4 MiB` repeated JSON) | `logs-sample.jsonl` | Compressed by `zstd` (`unique_blobs=10`, total complex fixture `uploaded_bytes=3,458 B`) |
| OverlayFS opaque dir (`trusted.overlay.opaque="y"`) | `etc/cron.d` | Opaque flag + `trusted.overlay.opaque` xattr restored intact |
| OverlayFS whiteout (`0/0` char dev) | `etc/issue.net` (`S_IFCHR`, `0/0`) | Restored as `0/0` char device (`UID=0`, `GID=0`, never shifted by `+uid_base`) |
| Unmapped UID/GID normalization (`uidOffset` subtract/add) | Verified in `TestCheckpointRoundTripAndTamperDetection` | `e.UID=0` in manifest; restored with `+uidOffset` |

## Commands Used

```bash
# Unit & negative AAD/tamper tests (host/VM):
go test -race -v ./spikes/s010-checkpoint

# Build static Linux binary and run full + 1 GiB incremental benchmark as root on XFS:
CGO_ENABLED=0 GOOS=linux go build -o bin/s010-spike ./spikes/s010-checkpoint
./scripts/vm.sh exec sudo /workspace/strata/bin/s010-spike
```

---

## Raw Measurements (2026-11-27 07:51:17Z, XFS `/var/lib/strata`)

```text
## S010 Raw Measurements (2026-11-27T07:51:17Z)

- Running as root (whiteout mknod + trusted.overlay.opaque): `true`
- FastCDC config: min=256 KiB, avg=1024 KiB, max=4096 KiB; cipher=XChaCha20-Poly1305; comp=zstd

### 1. Complex Feature Round-Trip Equality
entries=13 raw_bytes=71303245 uploaded_bytes=3458 unique_blobs=10 elapsed=225ms
sparse_file size=67108864 src_alloc_bytes=8192 dst_alloc_bytes=8192
roundtrip_equality=PASS

### 2. 1 GiB Tree Full vs Incremental Checkpoint (after 4 KiB mutation + 15 B new file)
tree_gen_elapsed=428ms  files=64  size_bytes=1073741824 (1024 MiB)
ckpt1_full: raw=1073741824 chunks=832 new_blobs=833 uploaded=872546214 store_total=872546214 (833 blobs) elapsed=21.209s throughput=48.3 MiB/s
ckpt2_incr: skipped_via_index=63/65 chunks_in_manifest=833 new_blobs=3 reused_chunks=12 uploaded=1078628 store_total=873624842 (836 blobs) elapsed=78ms
ckpt2_restore_verify=PASS
```
