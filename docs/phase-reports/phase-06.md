# Phase S6 Report — Hardening, SDKs & Release (`phase/06-release`)

- **Date:** `2026-12-25`
- **Branch:** `phase/06-release` (ready for human `--no-ff` merge to `main` and `v0.1.0` tag)
- **Plan range:** `S080`–`S089`

## 1. What Shipped

| Item | Commit | Summary |
|---|---|---|
| `S080` | `54cef07` | Froze `api/openapi.yaml` at `1.0.0`, added `pkg/client/oom.go` + conformance test, offline `scripts/gen-clients` (49 paths), zero-dependency `@strata/client` (`clients/ts/`). |
| `S081` | `7bfee81` | Bounded per-client token-bucket rate limiter (`429` + `Retry-After`), append-only secret-free API audit log wired to SQLite `audit`, `ListenConfig` keys, hardening tests. |
| `S082` | `070f062` | Threat-Model Traceability Matrix (`docs/security.md`), hashed TCP-TLS bearer compare, `tcp-tls` `ActorKey` normalization, live VM `abuse_cpu_burner` test (`22.30s`, 0 leaks). |
| `S083` | `b7a2796` | `.gitignore` `clients/ts/dist/`, `deploy/strata.tmpfiles.conf`, idempotent `deploy/install.sh` (`--upgrade`/`--dry-run`), Install & Upgrade section in `docs/operations.md`, VM smoke OK. |
| `S084` | `ed89e58` | `internal/backup` online SQLite `VACUUM INTO` + `PRAGMA integrity_check` + SHA-256 tamper/traversal rejection, `docs/runbooks/disaster-recovery.md`, host & VM DR drill PASS. |
| `S085` | `e224298` | `internal/ops/perf_integration_test.go` (`proj_id_base=270000`, 0 leaks) + `docs/performance.md`: warm start `p95=100ms`, inc cp `1.50MB`, hydrate `15.92MiB/s`, density `2.00MiB`/sb. |
| `S086` | `2c3bec1` | Finalized `README.md` (10-command Quick Start, 13 troubleshooting entries), `docs/architecture.md`, `docs/api.md`. |
| `S087` | `32314f5` | Clean-VM literal README walkthrough (`S087_EXIT=0`, `S087_README_E2E_OK`, 0 leftovers); fixed `checkpoint create` flag order in `README.md`. |
| `S088` | `2422047` | Normative `docs/hearth-contract.md` (`v1.0`) + fake-Hearth TLS contract test suite (`internal/contract/hearth_contract_test.go`, `PASS 0.04s -race`). |
| `S089` | this commit | `CHANGELOG.md` `[0.1.0]`, `docs/releases/v0.1.0.md`, this report, final `PROGRESS.md` & `MEMORY.md`. |

## 2. §20 Phase S6 Acceptance Checklist

- [x] OpenAPI v1 frozen (`1.0.0`, 49 paths, offline validation + route-contract test green).
- [x] Go (`pkg/client`) and TypeScript (`@strata/client`) clients generated & tested.
- [x] Rate limits (`429`), body size caps (`413`), API versioning tests, and API audit log complete.
- [x] Threat-model checklist closed (`docs/security.md` + `S082` fixes + live `abuse` VM test + `S047` escape suite re-verified).
- [x] Clean-VM README install works literally (`S087`, 0 leftovers).
- [x] Backup & restore drill executed (`S084`, tamper & traversal rejected).
- [x] Benchmarks published honestly (`docs/performance.md`).
- [x] Normative Hearth contract finalized & contract tests green (`S088`).
- [x] `v0.1.0` artifacts prepared cleanly on `phase/06-release` (awaiting human merge & tag).
