# ADR-0005: Checkpoint Format — Per-File Manifest with FastCDC Chunk Lists and Local Index

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/checkpoint.md`](../spike/checkpoint.md)

## Context

Checkpoints capture per-sandbox `upper/` (System Diff) and `home/` independently into a content-addressed opaque `BlobStore` (`localfs` now, Hearth HTTP later per Appendix A). Candidate A was opaque tar streams (full or manual xdelta); Candidate B was a structured per-file manifest referencing content-defined chunks (CDC) combined with a local `(inode, size, mtime, ctime)` file index.

## Decision

Adopt **Candidate B: per-file JSON manifest referencing FastCDC chunks** (`min=256 KiB`, `avg=1 MiB`, `max=4 MiB`) compressed with `zstd` (`SpeedDefault`, stored uncompressed if incompressible) and paired with a per-sandbox local file index (`(ino, size, mtime_ns, ctime_ns) -> chunk_ids`) for incremental scans.

## Measured Results & Plan Amendments

- **Round-trip fidelity (`S010` on XFS):** Verified byte-for-byte and metadata equality across regular files, UTF-8/emoji names, `user.*` xattrs, `trusted.overlay.opaque="y"` opaque dirs, `0/0` char whiteouts, hardlinks (`dev,ino`), relative symlinks, and `64 MiB` sparse holes (`8,192 B` host blocks preserved before and after restore).
- **1 GiB incremental benchmark (`64 x 16 MiB` files):**
  - Full checkpoint #1: `833` blobs (`872,546,214 B` uploaded) in `21.209 s` (`48.3 MiB/s`).
  - Incremental checkpoint #2 (`4 KiB` mutation + `15 B` file): skipped `63/65` unchanged files via local index, reused `12/13` CDC chunks in the mutated file, uploaded **`3` blobs (`1,078,628 B` = `0.10%` of tree)** in **`78 ms`** (`ckpt2_restore_verify=PASS`).
- **Scope Amendments (`S052`, `S053`, `S054`, `S056`):**
  - **`S052` (`chunker`):** Do NOT invoke `fastcdc-go v0.2.0` `NewChunker` unsynchronized across workers (package-global `table` race discovered in `S010`); implement or wrap a concurrency-safe FastCDC chunker.
  - **`S053` / `S054` / `S056` (`manifest` / `snapshot` / `restore`):** Normalize UID/GID relative to `uid_base` while handling `0/0` whiteouts specially (`UID=0, GID=0`, no `lchown` on restore per ADR-0003), and skip zero 4 KiB blocks + `Truncate(size)` to preserve sparse files.
