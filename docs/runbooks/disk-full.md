# Runbook: Disk Full (Host Data Dir & Sandbox ENOSPC)

## Symptoms
- Host admission control rejects starts with `409 capacity_exceeded` (`resource: disk_free_mb`).
- Inside a sandbox, writes fail with `ENOSPC` (XFS project quota reports `errno=28`).

## Diagnosis
```bash
df -h /var/lib/strata
xfs_quota -x -c 'report -p -h' /var/lib/strata
strata usage --owner <owner_id>
strata gc --dry-run
```

## Remediation
1. **Sandbox ENOSPC:** Inspect `strata usage <sandbox-id>`. Free files inside the sandbox or raise `limits.disk_mb` via `PATCH /v1/sandboxes/{id}`.
2. **Host disk full:**
   - Evict stopped warm sandboxes with verified checkpoints (`strata evict <id>`).
   - Run `strata gc` (never pass `--purge-unknown --force` without verifying unknown blobs are not from a newer/shared DB).
   - Shrink `cache.max_gb` if `<data_dir>/cache/chunks` grew too large.
   - Do **not** delete `upper/`, `home/`, or `blobs/` manually.
