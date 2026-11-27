# ADR-0007: Per-Owner Deduplication and HKDF Key Isolation

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Strata Phase S0 Spike
- **Evidence:** [`docs/spike/checkpoint.md`](../spike/checkpoint.md), [`AGENTS.md` Appendix A](../../AGENTS.md)

## Context

In multi-tenant storage systems, convergent or cross-tenant deduplication (`hash(plaintext)` shared across owners) leaks confirmation-of-a-file existence oracles across tenants (an attacker uploads a candidate file and observes whether the `PUT`/`blobs:check` step skips upload).

## Decision

1. **Deduplication is strictly per owner.** Never share chunk IDs, convergent ciphertexts, or storage references across different `owner_id` values.
2. For each `(owner_id, key_id)` pair, derive domain-separated 32-byte subkeys using **`HKDF-SHA256`** (`S049`):
   - `k_id` (`info = "strata:v1:chunk-id:<key_id>"`): keys `BLAKE2b-256(k_id, plaintext_chunk)` -> opaque `blob_id` (64 hex chars).
   - `k_enc` (`info = "strata:v1:chunk-aead:<key_id>"`): encrypts compressed chunk blobs.
   - `k_man` (`info = "strata:v1:manifest-aead:<key_id>"`): encrypts checkpoint manifests.
3. On the `BlobStore` boundary (Appendix A.1), all calls carry `X-Strata-Owner: <owner_id>` so server-side storage and GC accounting stay isolated per owner even if `blob_id` collisions were forged.

## Verified Properties (`S010`)

- Keyed BLAKE2b chunk IDs enabled `12/13` intra-owner chunk reuse across mutated `16 MiB` files (`ckpt2_incr`) while preventing external plaintext fingerprinting.
- Cross-owner AAD test (`openBlob("u_other", ...)` on a chunk sealed for `"u_test"`) fails immediately even when given the raw ciphertext blob.

## Consequences

- Cross-sandbox deduplication **within the same owner** (`clone` in `S061`, multiple sandboxes of the same user) still achieves full deduplication savings (`0.10%` delta in `S010`).
- Cross-owner image sharing continues to happen below checkpoints via read-only OverlayFS base/toolchain layers (non-secret OS packages).
