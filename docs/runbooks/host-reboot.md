# Runbook: Host Reboot & Post-Reboot Verification

## Pre-Reboot (Graceful Drain)
1. Stop accepting new sandbox starts in the caller platform.
2. Checkpoint and stop running sandboxes as needed (`strata stop <id>`).
3. Stop `stratad`: `systemctl stop stratad`.

## Post-Reboot Verification Checklist
1. Confirm XFS `prjquota` volume is mounted: `mountpoint /var/lib/strata && xfs_quota -x -c 'state -p' /var/lib/strata`.
2. Confirm `stratad` is active inside its protected slice: `systemctl status stratad strata-daemon.slice`.
3. Run host readiness checks: `strata doctor --remote`.
4. Confirm startup `Reconcile` completed cleanly (no leftover mounts, stale scheduler reservations, or failed sandboxes): `journalctl -u stratad -n 50 --no-pager`.
5. Confirm `GET /v1/host` and `GET /v1/stats` respond `200 OK`.
