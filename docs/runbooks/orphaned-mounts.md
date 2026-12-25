# Runbook: Orphaned Mounts, Netns, Veths & Cgroups

## Symptoms
- `strata doctor` or reconcile logs warn about leftover overlay mounts, veths, netns, or `strata.slice/*.scope` directories.
- Sandbox start fails with `EBUSY` or `device or resource busy`.

## Diagnosis
```bash
mount | grep strata
ip netns list | grep strata
ip link show | grep stv
ls -la /sys/fs/cgroup/strata.slice/
nft list table inet strata
```

## Remediation
1. Restart `stratad` first — startup `Reconcile` safely sweeps Strata-labeled orphans without touching foreign resources.
2. Verify no container process remains for the sandbox ID (`crun --root /run/strata/runtime list`).
3. Only if a specific mount remains stuck after restart, verify no open FDs (`lsof +f -- <path>`) and unmount cleanly (`umount <rootfs>`). Never manually delete `upper/` or `home/` unless explicitly purging.
