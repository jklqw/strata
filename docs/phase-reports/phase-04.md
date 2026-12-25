# Phase S4 Report — Checkpoints & Encryption (`phase/04-checkpoints`)

- **Date:** 2026-12-19
- **Branch:** `phase/04-checkpoints` (NOT merged yet; awaiting human confirmation)
- **Plan range:** `S049`–`S066` plus code-review fixes `F1`–`F8` and local dev test console `X1`

## 1. What Shipped

| Area | Commits | Summary |
|---|---|---|
| Keys & Crypto (`S049`–`S050`) | `fb21261`, `c584e1b` | `KeyProvider` (`local` `0600` + `http` Appendix A.2), HKDF-SHA256 per-owner derivation (`k_enc`/`k_id`/`k_manifest`/`k_index`), `STRB v2` (`ADR-0013`), `XChaCha20-Poly1305` default & `AES-256-GCM` selectable, `HMAC-SHA256` keyed chunk IDs, independent Python verifier (`make verify-vectors`). |
| BlobStore & Chunker (`S051`–`S052`) | `a55af9f`, `cd3e217`, `a5fca9c` | `os.Root`-confined `LocalFS` + Appendix A.1 `HTTPClient` + conformance suite; race-free normalized FastCDC (`256 KiB / 1 MiB / 4 MiB`) + bounded `zstd` decompression-bomb guards. |
| Manifest & Scanner (`S053`–`S054`) | `295976c`, `6336076` | Streaming bounded-memory encrypted manifest (`ADR-0014`, whiteouts, opaque dirs, allow-listed xattrs, sparse extents, hardlinks, rollback watermarks); `openat2`-rooted scanner with `ModeBestEffort` & `ModeConsistent` freeze/thaw. |
| Checkpoint & Restore (`S055`–`S056`) | `8e115e8`, `f546e1b` | Resumable two-phase checkpoint jobs; `ADR-0015` uncharged staging + `RENAME_EXCHANGE` atomic swap + rollback override audit + startup `Reconcile`. |
| Retention, GC, Usage (`S057`–`S058`) | `5bf56cb`, `bab478a` | Retention floors + pin/label/prune; two-pass tombstone GC with sanity brakes, per-owner locking, and usage drift checks. |
| Evict/Hydrate & Hooks (`S059`–`S060`) | `4ee1fd0`, `d279f34` | Two-phase same-FS trash eviction + auto-hydrate on `:start`; signed `pre_start`/`post_stop` webhooks with SSRF guards (`docs/hearth-contract.md`). |
| Clone, Diff, Rebase (`S061`–`S063`) | `a36f271`, `df8a72d`, `7ccdea7` | Same-owner manifest re-seal clone (`ADR-0016`, zero data-chunk copy); streaming diff API; encrypted package manifests + experimental opt-in rebase. |
| Review Fixes (`F1`–`F8`) | `1f5c298`..`5e07208` | `F1` FS writer lock + post-trash anchor verification; `F2` removed global `opMu` (non-blocking `tryLockSandbox` `Reconcile`); `F3` unknown-provenance blob protection (`--purge-unknown --force`, 7d age); `F4` targeted batch `IN (...)` GC queries; `F5` removed `DisableGraceFloorForTests` & `MinGraceFloor=1h`; `F6` checked userns UID/GID bounds & `setuid` policy; `F7` `hooks.allow_cidrs` validation; `F8` scoped `.gitleaks.toml` + negative planted-key CI check. |
| Verification Suites (`S064`–`S065`) | `75ba7af`, `093dc08` | 500 host + 50 VM round-trip property seeds with independent `os.OpenRoot` comparator, 1M-entry memory bound (`0.16 MiB` heap delta), `SIGKILL` crash matrix, tamper matrix, hostile corpus; 10M nonce uniqueness, all-field AAD, key-version rotation, rollback/fork, isolation & secret-leak tests, 4 fuzz targets. |
| Dev Test Console (`X1`) | `68b82de`, `f760894` | Separate unprivileged loopback-only `cmd/strata-console` (`pkg/client` proxy, one-time startup token, `HttpOnly`/`SameSite=Strict`, CSRF, Host/Origin/CSWSH checks, strict CSP, zero `innerHTML`, SHA-256-verified vendored `xterm.js`), `scripts/dev-console.sh`, Lima port forward `127.0.0.1:8088`, `docs/console.md`. |
| Documentation (`S066`) | this commit | `docs/checkpoints.md`, `docs/encryption.md`, `docs/gc.md`, `docs/eviction.md`, updates to `docs/security.md`, `docs/configuration.md`, `docs/dev-vm.md`, `CHANGELOG.md`, and this report. |

## 2. Phase S4 Acceptance Matrix (Verified 2026-12-19)

| Criterion | Command / Evidence | Result |
|---|---|---|
| Host lint, unit/race, build, vuln, secrets, independent crypto vectors | `make lint test build vuln secrets verify-vectors` | **PASS** (`HOST_GATE_EXIT=0`, 0 lint issues, 0 vulns, 122 commits 0 leaks, 3/3 `STRB v2` vectors OK via `python 3.14.8` / `cryptography 49.0.0`) |
| OpenAPI 3.1 offline contract validation | `go test -v -count=1 -run TestOpenAPISpecValidationOffline ./internal/api/...` | **PASS** (`0.15s`) |
| Checkpoint → evict → hydrate identity, `apt` / `dpkg --verify`, 60% XFS quota, `SIGKILL` recovery | `STRATA_ITEST=1` VM suite (`internal/snapshot`, `internal/checkpoint`, `internal/restore`) | **PASS** (`7.042s`, `58.640s`, `1514.246s`; `TestS064RoundTripProperty50SeedsVM` `130.22s`, `TestS064CrashMatrixSIGKILLVM` `25.33s`) |
| Incremental checkpoint uploads only changed chunks | Covered in `internal/checkpoint` & `internal/restore` (`S064`) | **PASS** |
| Tampering, rollback, wrong key/owner rejected | Covered in `internal/crypto`, `internal/manifest`, `internal/restore` (`S064`–`S065`) | **PASS** |
| GC safety (model test, unknown blobs preserved, targeted batch scaling, grace floor 1h) | `STRATA_ITEST=1` VM suite (`internal/gc`, `internal/usage`) | **PASS** (`123.663s`, `3.537s`) |
| Signed hooks & SSRF guards | `STRATA_ITEST=1` VM suite (`internal/hooks`) | **PASS** (`9.170s`) |
| Clone, Diff, Experimental Rebase | `STRATA_ITEST=1` VM suite (`internal/clone`, `internal/diff`, `internal/rebase`) | **PASS** (`16.734s`, `74.019s`, `183.432s`) |
| Local web test console smoke test (real `stratad` + XFS + Unix socket) | Live VM smoke test (`unauth=401 bad_host=403 host=200 no_csrf=403 gc_dry_run=200`) | **PASS** |

## 3. Deferred / Known Issues

- **Uncommitted working-tree items NOT part of `S066`:** `review-s4.tgz` (archive artifact), and pre-existing minor edits in `cmd/strata-init/init_integration_test.go`, `deploy/vm/provision.sh`, `internal/cgroup/cgroup_integration_test.go`, `internal/nft/nft_integration_test.go`, `internal/overlay/overlay_integration_test.go`, `internal/restore/s064_tamper_bounds_test.go`. Left unstaged pending human review.
- **Plaintext on host while warm/running:** mitigated operationally via LUKS/dm-crypt or fscrypt (`strata doctor` warns); documented honestly in `docs/encryption.md`.
- **AES-GCM process-local `2^32` counter:** resets on `stratad` restart; default cipher remains `XChaCha20-Poly1305` (192-bit nonces).
- **Rebase remains EXPERIMENTAL:** gated behind `experimental.rebase: false`.

## 4. Recommendation for Phase S5 (`S067`–`S079`)

Proceed to `phase/05-ops` (after human approves merging `phase/04-checkpoints` into `main`):
1. Build per-sandbox stats collector (`S067`), Prometheus + stats SSE (`S068`), and unified usage API (`S069`) — the web test console can immediately display live RAM/CPU/pids/net metrics once `S068` lands.
2. Wire idle auto-stop with final checkpoint (`S070`), admission control (`S071`), OOM policy (`S072`), abuse detectors (`S073`), freeze-on-idle (`S074`), local chunk LRU cache (`S075`), live limits (`S076`), daemon hardening (`S077`), and 50-sandbox soak (`S078`).

## 5. Demo Steps

```bash
# Start dev stratad + local web test console in strata-dev VM:
./scripts/dev-console.sh
# Open the printed http://127.0.0.1:8088/login?token=... URL in your browser.
# Follow the 15-minute walkthrough checklist in docs/console.md.
# Stop when done:
./scripts/dev-console.sh stop
```
