# Code & Repository Conventions (`PATTERNS.md`)

Established conventions for Strata (updated as patterns are introduced):

- **Commits:** Conventional Commits (`<type>(<scope>): <imperative subject <= 72 chars>`) with `Plan-Commit: Sxxx` and `Verified: ...` footers (per `AGENTS.md` Appendix B).
- **Branches:** `phase/NN-name` branched from `main`; merge to `main` with `--no-ff` only after §20 phase acceptance passes.
- **Memory updates:** Update `.agent/memory/PROGRESS.md` in the same commit as the work; keep `MEMORY.md` <= 80 lines.
- **Path safety (for upcoming privileged code):** Use `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`); never concatenate untrusted paths.
- **Go conventions:** To be pinned in `S002` (`go.mod`, `.golangci.yml`, `.editorconfig`).
