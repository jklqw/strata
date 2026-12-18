# Strata Encryption Architecture, Key Hierarchy & Threat Model

Strata encrypts all off-host checkpoint data (**System Diff** and **Home** chunks plus manifest roots and chunked manifests) client-side before upload to any [`BlobStore`](../internal/blobstore) backend (`ADR-0006`, `ADR-0007`, `ADR-0013`, `ADR-0014`).

---

## 1. Key Hierarchy & Key Providers (`internal/keys`)

Every tenant (`owner_id`, strictly validated ASCII `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` with no `".."`) owns an independent cryptographic tree:

```
  Master Key (LocalProvider)             Remote Hearth POST /v1/keys:derive (HTTPProvider)
             │                                             │
             │ HKDF-SHA256                                 │
             ▼                                             ▼
    Owner Root Key (k_owner, 32 B) ◄───────────────────────┘
             │
             ├── HKDF-SHA256("strata/v1/purpose/" || "enc"      || owner_id || ver_be32) ──► k_enc      (AEAD chunk/blob payload)
             ├── HKDF-SHA256("strata/v1/purpose/" || "id"       || owner_id || ver_be32) ──► k_id       (HMAC-SHA256 chunk IDs)
             ├── HKDF-SHA256("strata/v1/purpose/" || "manifest" || owner_id || ver_be32) ──► k_manifest (manifest root & chunks)
             └── HKDF-SHA256("strata/v1/purpose/" || "index"    || owner_id || ver_be32) ──► k_index    (reserved)
```

- **Unambiguous domain encoding:** All HKDF inputs use 4-byte big-endian length prefixes (`encodeLenPrefixed`) so variable-length strings can never collide across boundaries.
- **No cross-owner deduplication (`ADR-0007`):** Because `k_id` depends on `owner_id`, identical plaintext across two different owners hashes to independent 256-bit `HMAC-SHA256(k_id, plaintext)` chunk IDs and lives under separate `sha256(owner_id)` BlobStore namespaces. This eliminates cross-tenant confirmation/existence oracles.
- **Local provider hardening (`LocalProvider`):** `keys.local.master_key_file` (default `/etc/strata/master.key`) MUST be a regular non-symlink file, mode `0600`, owned by the `stratad` effective UID, exactly 32 bytes, and not all-zeros. `strata doctor` verifies usability prior to checkpoint creation.
- **Remote provider (`HTTPProvider`, Appendix A.2):** Uses HTTPS (`TLS >= 1.2`) + bearer token or mTLS, caches owner root keys **in memory only** with short TTL eviction + best-effort zeroization, and never writes raw keys to SQLite or disk.
- **Leak-resistant wrappers:** `SecretKey` and `DerivedKey` redact formatting (`%v`, `%+v`, `%#v`, `%x`), return `"[REDACTED]"` to `log/slog` (`LogValuer`), and refuse `json.Marshal` / `TextMarshaler`.

### Key-Version Rotation & Historical Decryption

- `GetOwnerKey(ctx, ownerID, purpose, 0)` returns the provider's current active key version (`1` by default, rotatable via `LocalProvider.SetActiveKeyVersion` or remote Hearth `key_version`).
- `LocalProvider` formats deterministic non-secret key IDs as `loc-v<N>-<24-hex>` (`loc-v1-...`, `loc-v2-...`).
- Every encrypted blob carries its non-secret `Header.KeyID` (authenticated inside AAD). When opening an older checkpoint, restore/retention/clone/diff inspect the blob prefix via `crypto.ExtractKeyID`, resolve the historical `(purpose, key_version)` key via `keys.ResolveKeyByID` (checking the active key first, then `KeyByIDResolver` or parsed `v<N>` version), and verify `DerivedKey.KeyID == Header.KeyID` in constant time before decrypting.
- Cloned manifests re-seal manifest metadata under the active `key_version` while reusing historical `data` chunks; `restore` resolves per-chunk `k_enc` and `k_id` from each chunk header's `key_id` so mixed-version checkpoint trees restore cleanly.

---

## 2. Blob Envelope Format (`STRB v2`, `ADR-0013`)

```
Offset   Length        Field         Notes
────────────────────────────────────────────────────────────────────────────────
0        4             magic         "STRB"
4        1             version       0x02 (FormatVersion = 2; others rejected)
5        1             cipher_id     1 = XChaCha20-Poly1305 (default), 2 = AES-256-GCM
6        1             key_id_len    1..128 (0 or >128 rejected prior to slicing)
7        key_id_len    key_id        ASCII [A-Za-z0-9._:-]
7+klen   nonce_len     nonce         24 B (XChaCha20-Poly1305) or 12 B (AES-256-GCM), CSPRNG
...      var           ciphertext    AEAD encrypted payload + 16 B Poly1305/GCM tag
```

### Canonical Additional Authenticated Data (AAD)

```
AAD = len_be32("strata/v2/blob-aad")
   || len_be32(owner_id)
   || len_be32(chunk_id)
   || len_be32("STRB")
   || len_be32([version])
   || len_be32([cipher_id])
   || len_be32(key_id)
```

Mutating any header byte (`magic`, `version`, `cipher_id`, `key_id_len`, `key_id`), swapping blobs between `owner_id`s or `chunk_id`s, or downgrading ciphers causes tag authentication failure (`crypto.ErrAuthFailed`) without partially decrypting or revealing oracle detail (`checkpoint.corrupt` opaque external failure).

### Independent Cross-Implementation Verification

Known-answer vectors in [`internal/crypto/testdata/vectors.json`](../internal/crypto/testdata/vectors.json) (originally generated with `libsodium 1.0.22` and `python-cryptography 49.0.0`) are verified continuously by both Go unit tests and [`scripts/verify-crypto-vectors.py`](../scripts/verify-crypto-vectors.py) (`make verify-vectors`, CI job `crypto-vectors`) using an independent Python `HChaCha20` + `ChaCha20Poly1305` / `AESGCM` implementation. `.gitleaks.toml` scopes its vector-hex allowlist exclusively to `^internal/crypto/testdata/vectors\.json$`, enforced by [`scripts/verify-gitleaks.sh`](../scripts/verify-gitleaks.sh).

---

## 3. Rollback & Fork Protection (`internal/manifest/rollback.go`)

SQLite records monotonic per-`(sandbox_id, scope)` high-water marks in `manifest_watermarks(highest_seq, manifest_hash)`:

1. Normal progression advances `highest_seq` monotonically and verifies `parent_manifest_hash == stored_hash` when `seq == highest_seq + 1`.
2. **DB-listed time-travel:** Restoring a valid older checkpoint that IS listed (`status = 'completed'`) in `checkpoints` for that `(sandbox_id, scope)` is permitted without `--force` iff its decrypted `seq`, `manifest_sha256`, `parent_manifest_hash`, and adjacent DB links agree. **Time-travel and checkpoint deletion never lower `highest_seq`.**
3. **Hostile/forged rollback or fork:** A stale manifest absent from `checkpoints`, a same-`seq` manifest with a different `manifest_sha256`, or a broken `parent_manifest_hash` chain is rejected (`ErrRollbackDetected` / `ErrForkDetected`).
4. **Clone & rebase isolation:** Cloned and rebased sandboxes receive brand-new `sandbox_id`s and start fresh independent watermarks at `seq = 1`.
5. **Audited override:** Passing `--force` writes an immutable `audit` row (`action = 'manifest.rollback_override'`, `outcome = 'forced'`) inside the same transaction.

---

## 4. Honest Threat Model & Limits

1. **Plaintext on the host while warm or running:** While a sandbox is `running`, `paused`, or `stopped(warm)`, `<data_dir>/sandboxes/<id>/{upper,work,home}` and local staging paths reside unencrypted in host directories. Operators MUST back `STRATA_DATA_DIR` with host-level disk encryption (`dm-crypt`/LUKS or `fscrypt`); `strata doctor` warns when the underlying mount is unencrypted.
2. **Daemon `root` and `KeyProvider` trust:** Any actor who compromises host `root` or controls the `KeyProvider` (`master.key` or Hearth `/v1/keys:derive`) can derive owner keys and decrypt checkpoints. Strata protects confidentiality against untrusted **storage backends** (`BlobStore`, object-store backups, passive disk snapshots after eviction) and against **malicious tenants** inside sandboxes.
3. **Best-effort `Zeroize()` under Go's runtime/GC:** `SecretKey.Zeroize()` and `DerivedKey.Zeroize()` overwrite fixed `[32]byte` arrays in memory, but Go's copying/moving stack growth and garbage collector cannot guarantee old memory copies are wiped immediately. Keys are kept strictly out of logs, SQLite, JSON APIs, and disk caches.
4. **AES-256-GCM process-local invocation cap (`2^32`):** Because random 96-bit GCM nonces degrade after `~2^32` messages per key (NIST SP 800-38D §8.3), `Sealer` enforces an in-memory per-`(owner, key_id)` limit of `2^32` invocations. **Caveat:** this counter is process-local and resets when `stratad` restarts. Operators choosing `crypto.cipher: aes256gcm` MUST rotate `key_version` periodically, or keep the default `xchacha20poly1305` (192-bit nonces).
5. **Compression-before-encryption (`zstd`) size side channel:** Plaintext chunks are FastCDC-chunked and optionally compressed (`zstd` bypassed automatically on incompressible data; [`docs/chunker.md`](chunker.md)) before AEAD sealing. Ciphertext lengths therefore leak approximate plaintext compressibility and chunk size distributions (~256 KiB..4 MiB). Directory names, filenames, symlinks, xattrs, and small sparse metadata are packed together into compressed multi-entry manifest chunks rather than stored one blob per file, preventing per-file size or filename-length leaks in BlobStore.
