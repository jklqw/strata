# Code & Repository Conventions (`PATTERNS.md`)

Established conventions for Strata (updated as patterns are introduced):

- **Commits:** Conventional Commits (`<type>(<scope>): <imperative subject <= 72 chars>`) with `Plan-Commit: Sxxx` and `Verified: ...` footers (per `AGENTS.md` Appendix B).
- **Branches:** `phase/NN-name` branched from `main`; merge to `main` with `--no-ff` only after §20 phase acceptance passes.
- **Memory updates:** Update `.agent/memory/PROGRESS.md` in the same commit as the work; keep `MEMORY.md` <= 80 lines.
- **Path safety (for upcoming privileged code):** Use `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`); never concatenate untrusted paths.
- **Go conventions:** Go `1.27.4` pinned (`go.mod`, `.golangci.yml` v2); pure-Go `modernc.org/sqlite` for `CGO_ENABLED=0` static/cross builds; wrap context IDs in `internal/log`.
- **API `:action` routes:** Go `http.ServeMux` rejects `/{id}:action`; register prefix `/v1/resource/` and parse suffix `:action` inside the handler.
- **Root VM privilege-drop tests:** Use re-exec via a temp copy in a `0755` dir dropped to `65534:65534` (`nobody`) to test non-root rejection (`SO_PEERCRED`) under `sudo`.
- **No shell commands in daemon:** Never invoke `sh -c`/`bash -c` inside `internal/` (enforced by `TestNoShellCommandsInInternalPackages`); always use explicit `exec.CommandContext` argument vectors.
- **Background loop shutdown:** Signal an internal `closedCh` on `Close()` before `wg.Wait()` alongside `ctx.Done()` in background goroutines (`Controller.RunReconcileLoop`) so deferred cleanup never deadlocks if an early startup error returns before `stop()` cancels `ctx`.
- **SQLite test fixtures with FK constraints:** Tests exercising `runtime_containers` (`sandbox_id REFERENCES sandboxes(id)`) must insert real `sandboxes` rows cleanly first.

