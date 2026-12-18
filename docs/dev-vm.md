# Strata Dev VM

Privileged Strata spikes and gated integration tests (`STRATA_ITEST=1`) require root on a Linux host with cgroup v2, overlayfs, user namespaces, nftables, OCI runtimes (`crun`, `runc`, `runsc`), and an XFS volume mounted with `prjquota`.

The dev VM provides this reproducible environment on Linux, macOS, and Windows workstations.

## Provisioned Capabilities

- **OS:** Ubuntu 24.04 LTS (`noble`), 4 vCPUs, 8 GiB RAM, 30 GiB thin root disk
  - Host baseline recorded 2026-11-27: 12 host CPUs, 17.4 GiB total RAM (~9.1 GiB available before VM boot, plus 8 GiB swap); 8 GiB VM RAM fits comfortably with QEMU demand-paged allocation.
- **Data volume:** 20 GiB sparse loopback XFS image (`/var/lib/strata-xfs.img`) mounted at `/var/lib/strata` with `loop,rw,prjquota`
- **Cgroups:** cgroup v2 unified hierarchy (`/sys/fs/cgroup`)
- **Runtimes:** `crun`, `runc`, and gVisor `runsc`
- **Toolchain & system packages:** Go `1.27.5`, `nftables`, `iproute2` (`tc`), `xfsprogs`, `quota`, `uidmap`, `mmdebstrap`, `debootstrap`, `sqlite3`, `zstd`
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

## Supply Chain Verification

`deploy/vm/provision.sh` and `scripts/install-dev-tools.sh` pin tool versions and verify SHA-256 checksums (plus GPG key fingerprint and apt package signing for `runsc`) against official upstream checksum files:

| Component | Pinned Version | Verification / Expected Hash | Official Source |
|---|---|---|---|
| Go (`linux/amd64`) | `1.27.5` | `sha256:174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91` | `https://dl.google.com/go/go1.27.5.linux-amd64.tar.gz.sha256` & `https://go.dev/dl/?mode=json` |
| Go (`linux/arm64`) | `1.27.5` | `sha256:6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb` | `https://dl.google.com/go/go1.27.5.linux-arm64.tar.gz.sha256` & `https://go.dev/dl/?mode=json` |
| gVisor APT signing key | `20261214.0` (`runsc`) | `sha256:757d2ebdf00cdc5661f88443e2bea848d3e2ded0780cbcd2d811be05e0c1d5dd`; GPG fpr `6F1DF85E3A71C24918E727D56FC6D554E32BD943` | `https://gvisor.dev/archive.key` (`signed-by` apt `Release`/`Packages`) |
| `golangci-lint` (`linux/amd64`, `arm64`) | `v2.15.0` | `amd64: 9b7fe6a6bf6334b98decf8d86b11415ea7889afdabdd1959fdce23af2a9ebcea`; `arm64: b4d8f17068b35ee6060cc2f69a16fb48740d706fbba81661c318649c114a6998` | `https://github.com/golangci/golangci-lint/releases/download/v2.15.0/golangci-lint-2.15.0-checksums.txt` |
| `gitleaks` (`linux/x64`, `arm64`) | `v8.30.1` | `x64: 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`; `arm64: e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080` | `https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt` |
| `lima` (`Linux/x86_64`, `aarch64`) | `v2.3.0` | `x86_64: cc8ba97f1c801b899f7c9eda9919dfc4ce4fa2c140c53e5add15aa2d0a1936f9`; `aarch64: 7e295d243d9b9439fa05628500daff4371a6861cc7e995ac4af4a0781f736cc6` | `https://github.com/lima-vm/lima/releases/download/v2.3.0/SHA256SUMS` |
| `govulncheck` | `v1.10.0` | Verified via Go module sumdb (`sum.golang.org`) | `golang.org/x/vuln/cmd/govulncheck@v1.10.0` |
| Ubuntu base packages (`crun`, `runc`, …) | Ubuntu `noble` | Verified by Ubuntu APT archive GPG keys (`ubuntu-archive-keyring`) | Official Ubuntu 24.04 APT repositories |

