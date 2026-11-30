# Phase S2 Report — Images & Layers (`phase/02-images`)

> **Date:** 2026-11-30
> **Branch:** `phase/02-images` (branched from `main` / `phase-01-done` at `299c003`)
> **Plan IDs:** `S021`–`S028` (plus housekeeping `7f558d6`, `d1b5e33` closing `B003`, and VM test resilience commits `f43690e`, `a8843ed`, `22a98e7`)
> **Status:** Complete — all §20 acceptance criteria and host/VM suites verified green; awaiting human confirmation before `--no-ff` merge to `main`.

## What Shipped

- **Housekeeping 1 (`7f558d6`):** Verified production Unix socket (`0660`, `0:gid` configured group ownership and `0660` root-only fallback when `listen.unix_group` is empty or unknown) in `internal/api` + `docs/configuration.md`.
- **Housekeeping 2 (`d1b5e33`):** Replaced network-bound `npx @redocly/cli` lint in `.github/workflows/ci.yml` with offline OpenAPI 3.1 validation (`TestOpenAPISpecValidationOffline` in `internal/api/openapi_test.go`) via `github.com/pb33f/libopenapi v0.44.0` + `github.com/pb33f/libopenapi-validator v0.16.5` (`govulncheck` clean), closing `B003`.
- **Content-Addressed Immutable Layer Store (`S021`, `e41637e`):** Implemented `internal/layers`:
  - Deterministic `strata-layer-tree-v1` SHA-256 digest over sorted POSIX entries (`path`, `type`, `mode`, `uid`, `gid`, size + payload SHA-256, `readlink`, device major/minor, sorted `Llistxattr`/`Lgetxattr`).
  - Root-owned (`0:0`) `0555` immutable sealing with atomic same-filesystem `rename(2)`, `.sealed` marker containing `meta.json` SHA-256 and metadata-only `strata-layer-stat-v1` digest, `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`) reads, SQLite sync, and reference-safe `Delete`/`GC`.
  - Live VM `TestLayerStoreRootOwnershipIDMapOverlayAndTamperLiveVM` proved sealed `0:0` layers mount via kernel `X-mount.idmap=0:200000:65536` + OverlayFS.
- **Image Manifests & Registry (`S022`, `ba204b4`):** Implemented `internal/images` enforcing semantic versioning, ordered `[base, toolchains...]` validation, `MaxLayers = 10` OverlayFS cap, duplicate rejection, aggregated SBOM inspect/verify, active-sandbox delete protection (`ErrInUse` from `sandboxes`), and explicit-only `GC`.
- **Base Recipe Format & Resumable Builder (`S023`, `447f18c`, `a8843ed`, `22a98e7`):** Implemented `internal/imagebuild`:
  - `strata.image/v1` YAML validation (`unix`/HTTPS/traversal checks) and root/isolated build guard.
  - `mmdebstrap` with `--dpkgopt=force-unsafe-io`, `--aptopt=Acquire::ForceIPv4 "true"`, `--aptopt=Acquire::Retries "3"`, `--aptopt=Acquire::http::Timeout "30"`, persistent `.deb` bind-mounted APT cache, `mmdebstrap_done` resume checkpoints, temporary `99mmdebstrap` drop-in stripping, pre-seal `syncFS()`, `setcap -r` + `Lgetxattr == ENODATA` verification, and `dpkg-query` SBOM extraction.
- **Image API, Job Handler & CLI (`S024`, `3f94a8e`):** Added `/v1/images`, `/v1/images:build`, `/v1/images:gc`, `/v1/images/{ref}`, `/v1/images/{ref}:verify`, `/v1/layers`, `/v1/layers/{digest}` in [`api/openapi.yaml`](../../api/openapi.yaml) + `internal/imagebuild/handler.go`, Go `pkg/client` methods, `cmd/strata image {build,ls,inspect,verify,rm,gc,layers}`, and fixed `internal/api/server.go` to dispatch through `mux.ServeHTTP` so `r.PathValue` populates properly.
- **`ubuntu-24.04` Base Recipe & Placeholder Init (`S025`, `f529043`):** Added `cmd/strata-init` placeholder and [`images/base/ubuntu-24.04.yaml`](../../images/base/ubuntu-24.04.yaml) with all 25 §8 packages, `C.UTF-8` locale, stripped `/usr/bin/ping` file capabilities, and VM verification via `VerifyFull`, host chroot, `X-mount.idmap`, `crun userns`, and `sudo` with bind-mounted `/etc/hosts`.
- **Composable Non-APT Toolchains (`S026`, `03b7f91`):** Added `internal/imagebuild/toolchain.go` + 5 official multi-arch (`amd64`/`arm64`) SHA-256-pinned recipes under [`images/toolchains/`](../../images/toolchains/):
  - `go` (`1.27.4`), `node-lts` (`24.22.3`), `python-3.12` (`3.12.16` + `uv 0.13.10`), `jdk-21` (`21.0.13+1.2`), `rust` (`1.100.1`).
  - Strict subtree validation (`/opt/strata/toolchains/<name>/` and `/etc/profile.d/strata-<name>.sh` only, HTTPS-only incl. redirect checks, zero `dpkg`/`apt` state).
  - Live VM `TestToolchainComposabilityMatrixLiveVM` passed all 5 singles, all 10 pairs, full 6-layer OverlayFS stack, and 6-idmap `crun userns`.
- **Pre-Mount Layer Verification & Tamper Refusal (`S027`, `ac8b551`):** Added `layers.MountVerifier`, `images.Registry.PrepareMount` / `ResolveToolchain`, `events.EventLayerTampered` (`layer.tampered`), and `cmd/stratad` wiring: first mount runs singleflight `VerifyFast` (`.sealed` + `meta.json` SHA-256 + `0555`/`0:0` + `ComputeStatDigest`), subsequent mounts hit daemon-lifetime cache without re-hashing, and tampered/unsealed layers are refused with a security event.
- **Documentation (`S028`, `865e65c`):** Authored [`docs/images.md`](../images.md) and synced [`docs/cli.md`](../cli.md) and [`README.md`](../../README.md).

## Deferred / Known Issues

- **Runtime integration & subid pool (`S029`–`S048`):** `MountVerifier` and `Registry.PrepareMount` are wired in `stratad` and exercised directly via unit/API/VM OverlayFS tests; full per-sandbox runtime mounting, netns `ping_group_range`, `strata-init` PID 1, and `/etc/hosts` generation land in Phase S3. Note from `S025`: `crun` `MS_PRIVATE` on `<rootfs>` requires parent directories above `<rootfs>` to grant execute (`x`) traversal for the container's mapped `uid_base`.
- **QEMU loopback XFS writeback variance (`strata-dev`):** Heavy multi-image builds (`mmdebstrap` + `os.Rename` + `syncFS` + `ComputeTreeDigest`) over the 20 GiB sparse loopback XFS image can experience kernel writeback throttling (`wbt_wait`). `TestBaseBuilderLiveVM` and `TestImageCLIAndAPIWithSBOMLiveVM` use `25m` test deadlines, and `Makefile` passes `-p 1 -timeout=60m` to `itest`. Run `fstrim` inside the VM periodically to reclaim thin disk space.

## Verification & Acceptance Commands

```bash
# 1. Host checks (lint, vet, uncached race unit tests, binaries, cross-compile, vuln & secret scans)
make lint
go test -count=1 -race ./...
make build vuln secrets
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./cmd/strata ./pkg/client
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build ./cmd/strata ./pkg/client
./bin/strata-init --version

# 2. Gated VM integration suite (includes S021-S027 live XFS, OverlayFS, idmap, crun userns, mmdebstrap, 5+10+1 toolchain matrix, and tamper refusal)
make vm-test
```

### §20 Phase S2 Acceptance Summary

| Criterion | Evidence | Result |
|---|---|---|
| Base layer (`ubuntu-24.04@1.0.0`) builds cleanly in isolated VM with 25 §8 packages, `C.UTF-8`, `setcap -r /usr/bin/ping`, and `strata-init` placeholder | `TestUbuntu2404BaseRecipeLiveVM` (`50.42s`), `TestBaseBuilderLiveVM` (`644.94s`), `TestImageCLIAndAPIWithSBOMLiveVM` (`494.19s`) | **PASS** |
| >= 4 non-apt toolchain layers (`5` built: `go`, `node-lts`, `python-3.12`, `jdk-21`, `rust`) verify & compose in every single, pair, and full stack over base | `TestToolchainComposabilityMatrixLiveVM` (`259.60s`: 5 singles + 10 pairs + `full_stack` + `full_stack_idmapped_crun`) | **PASS** |
| Cheap pre-mount verification on first mount after daemon start + tamper/unsealed refusal + `layer.tampered` event + explicit-only GC | `TestPreMountLayerVerificationAndTamperRefusalLiveVM` (`7.31s`), `TestLayerGCRespectsImageReferences` (`2.76s`), `TestRegistryLifecycleInspectVerifyDeleteAndGC` (`11.70s`) | **PASS** |
| Built layers owned by real root (`0:0`) work under kernel `X-mount.idmap` + `crun userns` | `TestLayerStoreRootOwnershipIDMapOverlayAndTamperLiveVM` (`20.07s`), `TestUbuntu2404BaseRecipeLiveVM` (`0:200000:65536`), `full_stack_idmapped_crun` | **PASS** |
| Host quality & security gates (`lint`, `go vet`, `-race`, `govulncheck`, `gitleaks`, offline OpenAPI 3.1, cross-compile) | `0` lint issues, all 15 tested Go packages green (`-count=1 -race`), `0` vulns, `0` leaks (`43 commits`), darwin/windows clean | **PASS** |
