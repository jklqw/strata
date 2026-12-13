# Chunker & Compression Policy (`internal/chunker`)

## Content-Defined Chunking (Race-Free FastCDC)

`internal/chunker` implements normalized FastCDC (Gear rolling hash with two-stage normalization `NC-2`) over an immutable 256-entry `gearTable` initialized once at package startup. Unlike `github.com/jotfs/fastcdc-go v0.2.0` (whose `NewChunker` mutates a package-global table under custom sizes; `ADR-0005` / `S010`), `Chunker` holds zero mutable shared state and is safe for concurrent `Split` / `SplitWithBuffer` calls across goroutines.

- **Defaults (`Appendix C`):** `min = 256 KiB`, `avg = 1 MiB`, `max = 4 MiB` (configurable within `4096 B <= min < avg < max <= 16 MiB`).
- **Stream-buffer independence:** `SplitWithBuffer` fills a `max`-sized window before scanning for cuts (except at EOF), ensuring identical chunk boundaries regardless of `io.Reader` read sizes (`1 B` vs `1 MiB`).

## Compression Policy & CRIME Side-Channel Note

- **Algorithm:** `zstd` (`github.com/klauspost/compress/zstd`, default level `3`), applied **before** authenticated encryption (`STRB v2`).
- **Cheap incompressibility bypass:** Before running `zstd`, `Compressor.Compress` samples up to three `4 KiB` windows (`start`, `middle`, `end`) with zero heap allocations and skips compression (`CodecNone`) if Shannon entropy exceeds `7.90` bits/byte, or if compressed output fails to save at least `32 B` and `1%` of raw length.
- **Bounded decompression (bomb protection):** `Decompress` enforces `zstd.WithDecoderMaxMemory`, `zstd.WithDecoderMaxWindow`, and `io.LimitReader(dec, maxOutputSize+1)` so neither malformed frame headers nor unbounded streaming frames can exceed `maxOutputSize` (returning `ErrDecompressedTooLarge`).
- **CRIME-style size side channel:** Compressing before encrypting reveals approximate compressed chunk size to an observer of the `BlobStore`. This is acceptable in Strata because deduplication, keys, and `BlobStore` namespaces are strictly per-owner (`ADR-0007`): no cross-tenant attacker can inject chosen plaintext alongside another owner's secrets.

## Verified Benchmarks & Dedupe Stability (`2026-12-13`, `AMD Ryzen 5 5500U`)

| Check / Benchmark | Result | Allocations | Notes |
|---|---|---|---|
| `TestChunkerDefaultConfigAndEditStability` (`32 MiB`, +128B / -64B edits) | `92.78%` chunk byte reuse (`28/30` chunks reused, `avg = 1,118,481 B`) | — | `256 KiB / 1 MiB / 4 MiB` NC-2 |
| `BenchmarkChunkerSplit-12` (`32 MiB` stream) | `1037.87 MB/s` (`32.33 ms/op`) | `48 B/op`, `1 allocs/op` | Caller-supplied `4 MiB` scratch |
| `BenchmarkCompressZstd-12` (`~952 KiB` JSON) | `4265.97 MB/s` (`0.233 ms/op`) | `501,847 B/op`, `1 allocs/op` | `zstd` level `3` |
| `BenchmarkCompressIncompressible-12` (`1 MiB` random) | `60273.43 MB/s` (`0.017 ms/op`) | `0 B/op`, `0 allocs/op` | Entropy pre-check bypass -> `CodecNone` |
