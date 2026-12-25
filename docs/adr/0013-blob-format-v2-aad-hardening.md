# ADR-0013: Versioned Blob Format v2 and Length-Prefixed Header AAD Binding

- **Status:** Accepted
- **Date:** 2026-12-13
- **Deciders:** Strata Phase S4 (`S050`)
- **Updates:** `AGENTS.md` §10.3, [ADR-0006](0006-checkpoint-cipher-xchacha20-poly1305.md)

## Context

`AGENTS.md` §10.3 drafted the encrypted blob envelope as:

`magic("STRB") | version(1) | cipher_id(1) | key_id | nonce | ciphertext | tag`

with `AAD = owner_id | chunk_id | version` (and the S010 spike used `strata:v1:<owner_id>:<blob_id>`).

Two gaps arise when moving to production (`S049`–`S050`):
1. **Variable-length `key_id`:** Hearth's `POST /v1/keys:derive` contract (Appendix A.2) returns string `key_id` identifiers rather than fixed 16-byte IDs, and `LocalProvider` generates deterministic parameter-derived `key_id` strings.
2. **Unambiguous AAD & header authentication:** Concatenating `owner_id | chunk_id | version` without length prefixes allows boundary ambiguity (`"a"+"bc"` vs `"ab"+"c"`), and omitting `magic`, `cipher_id`, and `key_id` from AAD leaves header metadata unauthenticated against substitution or cipher-downgrade tampering.

## Decision

Adopt **Blob Format Version 2 (`0x02`)** in `internal/crypto`:

1. **Wire Envelope:**
   `magic("STRB", 4B) || version(0x02, 1B) || cipher_id(1B) || key_id_len(1B, 1..128) || key_id || nonce(24B or 12B) || ciphertext || tag(16B)`
   - `cipher_id = 1`: `XChaCha20-Poly1305` (default, 24-byte random nonce).
   - `cipher_id = 2`: `AES-256-GCM` (selectable, 12-byte random nonce, enforced per-key `2^32` invocation safety cap).
2. **Canonical Length-Prefixed AAD:**
   `AAD = LP("strata/v2/blob-aad") || LP(owner_id) || LP(chunk_id) || LP("STRB") || LP([0x02]) || LP([cipher_id]) || LP(key_id)`
   where `LP(x) = uint32_be(len(x)) || x`.
3. **Strict Parsing:** Reject unknown versions (`!= 2`), unknown `cipher_id`, `key_id_len` outside `1..128`, truncated inputs, and payloads exceeding the configured plaintext cap before allocating plaintext buffers.

## Consequences

- Format version `1` (`0x01`) remains retired to the `S010` spike prototype and is rejected by production `internal/crypto`.
- Any single-bit mutation in `magic`, `version`, `cipher_id`, `key_id`, `nonce`, `ciphertext`, `tag`, `owner_id`, or `chunk_id` fails AEAD authentication or strict header validation immediately.
- Test vectors are generated and verified against independent implementations (`libsodium` and Python `cryptography`).
