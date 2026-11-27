# ADR-0006: Checkpoint Cipher — XChaCha20-Poly1305 Default with AES-256-GCM Option

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/checkpoint.md`](../spike/checkpoint.md)

## Context

Encrypted chunk and manifest blobs are stored in an untrusted or semi-trusted `BlobStore` (`localfs` or remote Hearth HTTP). The cipher MUST authenticate metadata binding chunks to their owner and content ID, tolerate large volumes of randomly generated nonces without nonce-reuse risk, perform well across hosts with or without AES-NI/AVX, and embed versioning to enable future algorithm agility.

Candidates evaluated:
- `XChaCha20-Poly1305` (24-byte random nonce per sealed blob)
- `AES-256-GCM` (12-byte random nonce)
- `AES-GCM-SIV`

## Decision

1. Default to **`XChaCha20-Poly1305`** (192-bit random nonces make random collision negligible even under high chunk churn, avoiding NIST SP 800-38D 96-bit random-nonce invocation caps).
2. Keep **`AES-256-GCM`** selectable via `crypto.cipher=aes256gcm` (`S012` / `S050`) using the same versioned envelope (`algorithm` byte/flag in header).
3. Bind every blob (chunks and manifests) with canonical Additional Authenticated Data:
   `AAD = "strata:v1:" || owner_id || ":" || blob_id`

## Measured Performance (`S010`)

- Combined `FastCDC + keyed BLAKE2b + zstd + XChaCha20-Poly1305` + loopback XFS writes on `strata-dev` sustained **`48.3 MiB/s`** across a `1 GiB` (`1,073,741,824 B`) uncached tree (`21.209 s`), and **`78 ms`** for a `4 KiB` delta incremental checkpoint.
- Negative unit tests (`TestCheckpointRoundTripAndTamperDetection`) confirmed immediate AEAD rejection on single-byte ciphertext tampering and cross-owner AAD substitution.

## Consequences

- `S050` (`internal/crypto`) MUST encode explicit format version, cipher suite ID, `key_id`, and nonce inside the envelope header, include test vectors, and provide constant-time AEAD failure handling without leaking key or plaintext bytes.
