# Runbook: Restore Failed

## Symptoms
- Restore/hydrate fails with `checkpoint.corrupt`, `rollback_detected`, `fork_detected`, or `ErrNotFound`.

## Diagnosis
- Inspect `GET /v1/events?type=checkpoint` and `stratad` logs for the exact `request_id`.
- Check `BlobStore` connectivity and `KeyProvider` health (`key_version` / `master.key` mode `0600`).

## Remediation
1. **Do not panic:** Failed restores never overwrite the previous `upper/` or `home/` (atomic `RENAME_EXCHANGE` swap occurs only after full verification).
2. **`checkpoint.corrupt`:** Confirm whether a blob was truncated, corrupted, or swapped across owners/sandboxes. Do not bypass AEAD verification.
3. **`rollback_detected` / `fork_detected`:** Verify you are restoring a DB-listed completed checkpoint. Only pass `--force` after confirming the older checkpoint is intentional; forced overrides write an immutable `audit` row.
4. Check `docs/eviction.md` and `docs/encryption.md` for full invariants.
