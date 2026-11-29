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
  - Lima `v2.3.0` installed user-locally (`~/.local/bin/limactl`), running Ubuntu 24.04.5 LTS (`noble`, 4 vCPU, 8 GiB RAM / 7936 MiB, 30 GiB thin root disk).
  - `/var/lib/strata` backed by 20 GiB sparse loopback XFS image (`/var/lib/strata-xfs.img`) with `prjquota` accounting + enforcement `ON`.
  - Cgroups: `cgroup2fs` at `/sys/fs/cgroup`.
  - Runtimes inside VM: `crun 1.14.1`, `runc 1.3.4`, `runsc release-20261123.1` (gVisor apt repo uses `gvisor-bin/` multi-binary layout since 2026-07; apt package `runsc` handles it cleanly).
  - Go inside VM: `go1.27.4 linux/amd64`.
- **Host Capability Probe (`S005`, `docs/spike/host-probe.md`, 2026-11-27):**
  - VM kernel `6.8.0-147-generic` (Ubuntu 24.04.5 LTS): `overlay` mount with `redirect_dir=off,metacopy=off,index=off,xino=off` works and creates `0/0` char whiteouts.
  - Idmapped bind mount (`mount --bind -o X-mount.idmap=0:200000:65536`) works as an `overlayfs` `lowerdir` (`stat` reports `uid=200000 gid=200000`).
  - Ubuntu 24.04 sets `kernel.apparmor_restrict_unprivileged_userns=1` (`nobody` `unshare --user --map-root-user` gets `EPERM`), while root writing `/proc/<pid>/{setgroups,uid_map,gid_map}` directly succeeds for `0 200000 65536` (unlike `unshare --map-users` which uses `newuidmap` and checks `/etc/subuid`).
  - Cgroup v2 has all 5 required controllers (`cpuset cpu io memory pids`) plus `cgroup.freeze`, `cpu.max.burst`, `memory.events`, `memory.oom.group`, `memory.swap.max`.
  - `nft v1.0.9` table create/delete works; `net.ipv4.ip_forward` defaults to `0` (must be enabled by `stratad`).
- **Shared-Lower OverlayFS Spike (`S006`, `docs/spike/overlay.md`, 2026-11-27):**
  - Real `mmdebstrap --variant=minbase` Ubuntu 24.04 rootfs = `153 MiB` (`8,328` entries); building on loopback XFS without `--dpkgopt='force-unsafe-io'` took `1,064.7s` (`17m46s`) due to dpkg `fsync` (`S023` should pass `force-unsafe-io` + final `sync`).
  - Page-cache sharing proven across `N=1..20`: `Cached` `187,760 -> 190,220 kB` (`+2.4 MiB` across 19 additional sandboxes) vs `6,809,420 kB` for full copy; `avg PSS` at `N=20` is `10,418.5 kB` (`11,090.4 kB Shared_Clean`, `3.2 kB Private_Clean`) vs `21,659.0 kB` full copy; XFS disk blocks `df` stayed flat at `+0 MiB` (`582 MiB`) vs `+3,130 MiB` full copy.
  - Note: plain `du` on merged overlay mounts double-counts `lowerdir`, so disk accounting must inspect `upper/` + `home/` or XFS `prjquota`.
  - Thin VM disk reclamation requires `fstrim` on both `/var/lib/strata` (loopback XFS) and `/` (`vda1` ext4).
- **Runtime A (`crun` + userns + idmapped overlay) (`S007`, `docs/spike/runtime-a.md`, 2026-11-27):**
  - Complete stack works (`idmap 0:200000:65536` + overlay + `crun 1.14.1` userns): `apt-get install`, `useradd`, `sudo`, HTTPS `curl`, copy-up, hardlink (`nlink=2`), whiteout (`0/0` char), opaque dir (`trusted.overlay.opaque="y"`) all pass. Warm startup over 20 runs: `p50=21.7 ms`, `p95=23.2 ms`.
  - Upper ownership: container files shifted `+uid_base` (`root=200000`, `_apt=200042:265534`, `alice=210000`), EXCEPT kernel-created whiteouts (`0/0` char dev) which appear as host `uid=0 gid=0` -> checkpoint scanner MUST normalize IDs unmapped and record whiteouts explicitly without host UIDs.
  - `ping` gotcha: Ubuntu 24.04 `/usr/bin/ping` has `security.capability = cap_net_raw=ep`, causing `exec: EPERM` when `CAP_NET_RAW` is dropped, AND `SOCK_RAW` still fails `EPERM` even with `CAP_NET_RAW` when netns is owned by `init_user_ns`. Fix (`S025`+`S037`): `setcap -r /usr/bin/ping` in base + `sysctl net.ipv4.ping_group_range="0 2147483647"` on netns before launch. `dpkg` w/o `CAP_SETFCAP` warns once on `iputils-ping` and exits `0`.
- **Runtime B (`runsc` over host overlay) (`S008`, `docs/spike/runtime-b.md`, 2026-11-27):**
  - Default `runsc` uses `--overlay2=root:self` (writes vanish into internal filestore; host `upper/` stays empty). Strata's `runsc` driver **MUST** pass `--overlay2=none` and `--detach` (not `-d`), and unmount `<runsc-root>/null-netns` after `--network=sandbox` container delete (`EBUSY` otherwise).
  - With `--overlay2=none`: `apt-get`, `curl`, `useradd`, copy-up, hardlink, whiteout (`0/0`), `trusted.overlay.opaque="y"` pass; `sysbench cpu` = `378.42/s` (1.00x `crun`), `50k stat` = `7.22 us` (vs `4.56 us` `crun`), warm startup `p50=54.1 ms` / `p95=58.9 ms`; host page cache still shares (`Cached - Shmem` `+1.17 MiB` `N=1->10`), plus `+6.6 MiB/sandbox` `Shmem` and `~14.5 MiB` `PSS` at `N=10`.
  - Gaps: `alice` `sudo -n id` fails (`effective uid is not 0`), `ping` fails `failed to update creds with file privileges`, and host `upper/` carries unshifted `uid=0`/`10000` without an outer userns.
- **Disk Quota Spike (`S009`, `docs/spike/quota.md`, 2026-11-27):**
  - Dual XFS `prjquota` IDs (`upper+work` `#30001` vs `home` `#30002` via `chattr -p <id> +P`) enforce independent hard block + inode limits inside live `crun` + `userns` OverlayFS sandboxes (`home` stays writable when `upper` is 100% full; in-sandbox `df -h` reflects both limits).
  - XFS project quota returns **`errno=28 (ENOSPC)`** (not `EDQUOT`) on both block and inode (`ihard`) exhaustion.
  - Mismatched project IDs between `upper/` and `work/` cause OverlayFS copy-up/create to fail with **`Read-only file system`** (`EXDEV`); `S029`/`S042` **MUST** assign the same project ID to `upper/` and `work/`.
  - Accounting cost on 2,000 files: `xfs_quota report` `9.38 ms` O(1) vs `du -sb` `58.82 ms` O(N); zero measurable steady-state write penalty.
- **Checkpoint Prototype (`S010`, `docs/spike/checkpoint.md`, 2026-11-27):**
  - Per-file JSON manifest + FastCDC (`256 KiB / 1 MiB / 4 MiB`) + `zstd` + `XChaCha20-Poly1305` (HKDF-SHA256 `k_id`/`k_enc`/`k_man` per owner, canonical AAD) passes byte-for-byte & metadata round-trip on XFS (`entries=13`, whiteouts `0/0` `UID=0:0`, `trusted.overlay.opaque="y"`, `user.strata.tag` UTF-8 xattrs, hardlinks, relative symlinks, sparse `64 MiB` preserved at `8,192 B` allocated).
  - On `1 GiB` (`64 x 16 MiB` = `1,073,741,824 B`): full checkpoint #1 uploaded `872,546,214 B` (`833` blobs) in `21.209s` (`48.3 MiB/s`); incremental checkpoint #2 (`4 KiB` overwrite + `15 B` new file) skipped `63/65` files via `(ino,size,mtime,ctime)` index, reused `12/13` chunks, uploaded only `3` blobs (`1,078,628 B` = `0.10%`) in `78 ms` (`ckpt2_restore_verify=PASS`).
  - `fastcdc-go v0.2.0` mutates package-global `table` in `NewChunker`; `S052` must use a concurrency-safe CDC implementation.
- **Phase S1 Foundation (`S012`–`S020`, `0d9d5ec`, verified 2026-11-27):**
  - Dependencies: `go.yaml.in/yaml/v3 v3.0.4` (`S012`) and pure-Go `modernc.org/sqlite v1.63.0` (`S013`, `CGO_ENABLED=0` compatible, `-race` tested) both pass `govulncheck ./...` (`0` vulnerabilities).
  - `http.ServeMux` Go 1.22+ pattern constraint: wildcard `{id}` must occupy an entire slash-delimited segment, so `POST /v1/jobs/{id}:cancel` panics on registration. `internal/jobs/handler.go` registers `POST /v1/jobs/` and parses `":cancel"` explicitly.
  - Root VM `SO_PEERCRED` testing: when `make vm-test` runs `go test` as `uid=0`, an in-process Unix socket dialer succeeds as root. `internal/api/api_linux_test.go` copies the compiled test binary to a `0755` temp dir (escaping `0700 /tmp/go-build*`) and re-execs as `nobody` (`65534:65534`) to verify `403 forbidden` live.
  - `nftables` batch CLI rule: `nft -f -` executes `add table/chain/rule` reliably in Go tests, whereas unquoted CLI braces (`nft add chain ... { ... }`) fail tokenization.
  - Live `stratad` + `strata doctor --remote` in `strata-dev` on 20 GiB XFS `/var/lib/strata`: synchronous startup `CheckHost` takes ~0.7s, reports `sysctl_net WARN` (`ip_forward=0`) and `storage_encryption WARN`, passes kernel/overlay-idmap/cgroupv2/dual-projid XFS quota/AppArmor/tools, rejects `nobody` with exit `3` (`403`), and shuts down cleanly (`exit=0`) on `SIGTERM`.
- **Offline OpenAPI 3.1 Validation (`2026-11-29`):**
  - `github.com/pb33f/libopenapi v0.44.0` + `github.com/pb33f/libopenapi-validator v0.16.5` validate `api/openapi.yaml` (`3.1.0`) completely offline (`AllowFileReferences: false`, `AllowRemoteReferences: false`) inside `go test -run TestOpenAPISpecValidationOffline ./internal/api` and pass `govulncheck ./...` (`0` vulnerabilities), replacing `npx @redocly/cli` in CI (`B003` resolved).
- **Phase S2 `imagebuild` / `mmdebstrap 1.4.3` Facts (`S023`, verified `2026-11-30`):**
  - `mmdebstrap 1.4.3` refuses to run if target `<diffDir>` already exists and is non-empty, and persists `-o`/`--dpkgopt`/`--aptopt` lines into `etc/{dpkg/dpkg.cfg.d,apt/apt.conf.d}/99mmdebstrap`; persistent `.deb` cache must be bind-mounted inside `--setup-hook` AFTER `mkdir -p "$1/var/cache/apt/archives"` + `--skip=essential/unlink --skip=cleanup/apt/cache`, and `99mmdebstrap` drop-in lines (`force-unsafe-io`, `Acquire::ForceIPv4 "true"`) must be stripped before sealing.
  - `--aptopt=Acquire::ForceIPv4 "true"` avoids slow/failing IPv6 connects from Lima VM; Linux subprocesses need `Setpgid: true` + `Cancel` killing `-pgid` + `WaitDelay` to prevent `exec.CommandContext` hangs on child pipe FDs.
  - `setcap -r <path>` prints `"File ... has no capablity to remove"` (upstream typo) and exits `1` when a binary lacks capabilities; verify removal via `unix.Lgetxattr(path, "security.capability", nil) == unix.ENODATA`.
  - Live VM `TestBaseBuilderLiveVM` (`ubuntu-minbase-smoke` with `iputils-ping`, `ca-certificates` on 20 GiB loopback XFS) completed end-to-end in `580.35s` (`9m40s`, ~2x faster than `17m46s` without `force-unsafe-io`) with zero leaks (`testharness.AssertClean`); `Makefile` `itest` timeout raised to `30m`.
- **API & Image CLI Facts (`S024`, verified `2026-11-30`):**
  - `http.ServeMux` path parameters (`r.PathValue("id")`) are ONLY populated when invoking `mux.ServeHTTP(w, r)` directly. Calling a pre-resolved handler from `mux.Handler(r)` (`h.ServeHTTP(w, r)`) bypasses pattern matching and leaves `r.PathValue(...)` empty (`internal/api/server.go` updated to dispatch through `mux.ServeHTTP`).
  - Live VM `TestImageCLIAndAPIWithSBOMLiveVM` passed in `538.41s` (`cmd/strata` + `stratad` API Unix socket + `image.build` job + `ls` + `inspect --sbom` + `verify` + tampered `verify` `409` + `rm` + `gc` + zero leaks).


