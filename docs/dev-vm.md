# Strata Dev VM

Privileged Strata spikes and gated integration tests (`STRATA_ITEST=1`) require root on a Linux host with cgroup v2, overlayfs, user namespaces, nftables, OCI runtimes (`crun`, `runc`, `runsc`), and an XFS volume mounted with `prjquota`.

The dev VM provides this reproducible environment on Linux, macOS, and Windows workstations.

## Provisioned Capabilities

- **OS:** Ubuntu 24.04 LTS (`noble`), 4 vCPUs, 8 GiB RAM, 30 GiB thin root disk
  - Host baseline recorded 2026-11-27: 12 host CPUs, 17.4 GiB total RAM (~9.1 GiB available before VM boot, plus 8 GiB swap); 8 GiB VM RAM fits comfortably with QEMU demand-paged allocation.
- **Data volume:** 20 GiB sparse loopback XFS image (`/var/lib/strata-xfs.img`) mounted at `/var/lib/strata` with `loop,rw,prjquota`
- **Cgroups:** cgroup v2 unified hierarchy (`/sys/fs/cgroup`)
- **Runtimes:** `crun`, `runc`, and gVisor `runsc`
- **Toolchain & system packages:** Go `1.27.4`, `nftables`, `iproute2` (`tc`), `xfsprogs`, `quota`, `uidmap`, `mmdebstrap`, `debootstrap`, `sqlite3`, `zstd`
- **Workspace mount:** repository root mounted writable at `/workspace/strata`

## Usage (Lima — Default)

Install [Lima](https://lima-vm.io/) (`>= 2.0.0`) with QEMU/KVM (Linux) or VZ/QEMU (macOS):

```bash
make vm-up      # Create (first run) and boot 'strata-dev', running deploy/vm/provision.sh
make vm-shell   # Open an interactive shell at /workspace/strata
make vm-test    # Run gated integration tests (sudo -E STRATA_ITEST=1 make itest)
make vm-down    # Stop the VM
```

To run an arbitrary command inside the VM:

```bash
./scripts/vm.sh exec sudo ./scripts/probe-host.sh
```

## Usage (Vagrant Alternative)

Set `VM_DRIVER=vagrant` (requires Vagrant + `libvirt` or `virtualbox` provider):

```bash
VM_DRIVER=vagrant make vm-up
VM_DRIVER=vagrant make vm-test
VM_DRIVER=vagrant make vm-shell
VM_DRIVER=vagrant make vm-down
```

## Troubleshooting

- **Insufficient `/home` disk space:** Lima stores disk images under `~/.lima/strata-dev/` (the 30 GiB root qcow2 and 20 GiB XFS loopback file are sparse/thin-provisioned, consuming ~2.2–4 GiB of host blocks during typical spike runs).
- **Rootless QEMU KVM permissions on Linux:** Ensure `/dev/kvm` is accessible by your user (e.g., `kvm` group or `0666`).
- **XFS quota check inside VM:** Run `sudo xfs_quota -x -c 'state' /var/lib/strata` and confirm Project quota accounting and enforcement are `ON`.
