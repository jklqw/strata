# Runbook: Daemon State Backup & Disaster Recovery

## 1. What Is Backed Up (and What Is Not)

| Asset | Included in `internal/backup` bundle? | Notes |
|---|---|---|
| `strata.db` (SQLite WAL) | **YES** (online `VACUUM INTO` + `PRAGMA integrity_check`) | Never copy raw `strata.db` while WAL is active. |
| `/etc/strata/config.yaml` | **YES** (mode `0600`) | Contains paths/settings, never inline secrets. |
| `images/*.json` metadata | **YES** | Layer trees are content-addressed and rebuilt or synced separately. |
| `master.key` | **NO by default** (`IncludeMasterKey: false`) | Store master keys in an external KMS/vault; pass `--include-master-key` only for encrypted offline bundles. |
| Encrypted checkpoint blobs | **NO** | Stored durably in the configured `BlobStore` (localfs/HTTP/Drive). |
| Warm local `upper/` & `home/` | **NO** | Rebuildable from durable `BlobStore` checkpoints (`hydrate`). |

## 2. Backup Cadence & RPO/RTO

- **Recommended cadence:** Hourly online SQLite backup (`strata.db` + `config.yaml` + `images/`), replicated off-host immediately.
- **RPO:** Control-plane metadata ≤ 1 hour; checkpointed user data = last durable checkpoint.
- **RTO:** Control-plane rebuild ≤ 15 minutes; sandbox hydration scales with checkpoint size and `BlobStore` throughput.

## 3. Full-Host Rebuild & Restore Drill

1. Provision replacement Linux host (Ubuntu 24.04 LTS, kernel ≥ 6.1, XFS `prjquota` at `/var/lib/strata`).
2. Install Strata with `sudo ./deploy/install.sh` (do **not** start `stratad.service` yet).
3. Verify backup bundle integrity **before** restoring:
   - `backup.Verify(backupDir)` validates every file's SHA-256 digest and rejects tampered/traversal paths.
4. Restore daemon state (`stratad` must be stopped; pass `Force: true` only when replacing an existing DB):
   - `backup.Restore` stages `strata.db`, runs `PRAGMA integrity_check`, deletes stale `-wal`/`-shm` files, and atomically swaps into place.
5. Restore `master.key` (`0600 root:root`) from your KMS/vault if it was not included in the bundle.
6. Run `sudo systemctl start stratad.service && sudo strata doctor`.
7. Confirm startup reconcile completes cleanly and hydrate cold sandboxes from `BlobStore` checkpoints as needed.
