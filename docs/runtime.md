# Sandbox Runtime

> Note: Full runtime, isolation model, and security documentation will be expanded in `S048`. This document records verified runtime invariants and troubleshooting notes established during Phase S3.

## OCI Driver & State Directories (`internal/runtime`)

Strata drives `crun` (default, ADR-0001) or `runc` directly using argument vectors (never invoking a shell) over `stratad`-managed idmapped OverlayFS mounts (ADR-0003):

- **Bundle dir:** `<data_dir>/sandboxes/<id>/bundle/config.json` (generated via `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`).
- **Runtime state root:** `<data_dir>/runtime/<driver>/<id>/` (`--root`). `crun create` copies the bundle spec into `<rt_root>/<id>/config.json` alongside `<rt_root>/<id>/status` and `<rt_root>/<id>/seccomp.bpf`.

## `crun exec: error loading config.json` Root Cause & Fix

**Observed symptom:** On the first run of `scripts/demo-s3b.sh` immediately after a cold VM boot, `crun --root <rt_root> exec <id> ...` exited with `error loading config.json` right after sandbox startup.

**Root cause:**
1. Empirical probing in `strata-dev` (`crun 1.14.1`) established that `crun exec` resolves `<rt_root>/<id>/status` first and then reads **`<rt_root>/<id>/config.json`** (NOT `<bundle>/config.json`). When `<rt_root>/<id>/status` exists while `<rt_root>/<id>/config.json` is not yet readable/flushed or fails loading during a state transition, `crun exec` fails with `error loading config.json`.
2. In `internal/runtime`, two gaps amplified state/readiness races during exec:
   - `CrunRuncDriver.Exec` previously only inspected `stderr` when callers passed `opts.Stderr == nil`. Whenever callers passed a custom `Stderr` stream/buffer, runtime-level failures from `crun` (including `error loading config.json`, `container is not running`, and missing containers) were masked as normal guest `ExitCode: 1, err: nil`.
   - `Controller.Exec` previously checked only SQLite persisted state (`running`) without verifying live `Driver.State == running` and `strata-init: ready` in `<sbDir>/logs/console.log`, and had no bounded retry for proven transient state-load errors while live container state remained `running`.

**Fix:**
- [`CrunRuncDriver.Exec`](../internal/runtime/crun_runc.go) now always tees up to 8 KiB of `stderr` via a bounded buffer regardless of `opts.Stderr`, surfacing `ErrNotFound` and `ErrTransient` cleanly.
- [`Controller.Exec`](../internal/runtime/controller.go) waits for `StateRunning`, live `StatusRunning`, and `strata-init: ready` in `console.log` before executing, and performs bounded exponential-backoff retries **only** when `ErrTransient` is returned while live container state remains `StatusRunning`. Non-zero guest exit codes and stopped containers fail immediately without retry.
- `scripts/demo-s3b.sh` was cleaned of stray `tr` invocations and now captures `crun state` + `stratad.log` if exec fails.
