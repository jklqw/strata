# Verified Context & Host Facts

Only record facts directly observed via commands, `--help`, or official documentation in a session.

## Host Environment (observed 2026-11-27)
- **OS:** Fedora Linux 43 (Workstation Edition), `uname -a`: `Linux fedora 7.2.11-100.fc43.x86_64 #1 SMP PREEMPT_DYNAMIC Thu Oct 15 15:54:46 UTC 2026 x86_64 GNU/Linux`.
- **User:** `uid=1000(vbnm) gid=1000(vbnm) groups=1000(vbnm),10(wheel),967(toranon),1001(fuse)`.
- **Privileges:** `sudo -n true` fails (`sudo: a password is required`).
- **Virtualization:** `/dev/kvm` exists with mode `crw-rw-rw-` (accessible without root). `/usr/bin/qemu-system-x86_64` and `/usr/bin/qemu-img` are installed.
- **Runtimes & net tools on host:** `/usr/bin/crun`, `/usr/bin/runc`, `/usr/bin/podman`, `/usr/local/bin/docker`, `/usr/bin/nft`, `/usr/bin/tc`. `runsc` is not installed.
- **Python / Node / Package managers:** `/usr/bin/python3` (with `pyyaml`), `/usr/bin/pip3`, `/usr/bin/npm`, `~/.local/bin/uv`, `~/.local/bin/uvx`.
- **Upstream Go version (checked `https://go.dev/VERSION?m=text` on 2026-11-27):** `go1.27.4`.
- **Installed user-local dev tools (`~/.local/bin`):**
  - `go version go1.27.4 linux/amd64` (installed in `~/.local/go`).
  - `golangci-lint` `v2.15.0` (uses v2 config schema `version: "2"` in `.golangci.yml`).
  - `govulncheck` `v1.10.0`.
  - `gitleaks` `8.30.1` (uses `gitleaks git --pre-commit --staged` instead of removed `protect` subcommand).
- **Dev VM (`strata-dev`, verified 2026-11-27):**
  - Lima `v2.3.0` installed user-locally (`~/.local/bin/limactl`), running Ubuntu 24.04.5 LTS (`noble`, 2 vCPU, 4 GiB RAM, 10 GiB disk).
  - `/var/lib/strata` backed by 4 GiB sparse loopback XFS image (`/var/lib/strata-xfs.img`) with `prjquota` accounting + enforcement `ON`.
  - Cgroups: `cgroup2fs` at `/sys/fs/cgroup`.
  - Runtimes inside VM: `crun 1.14.1`, `runc 1.3.4`, `runsc release-20261123.1` (gVisor apt repo uses `gvisor-bin/` multi-binary layout since 2026-07; apt package `runsc` handles it cleanly).
  - Go inside VM: `go1.27.4 linux/amd64`.
