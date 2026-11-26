# Strata Decisions Log

Append-only log of architectural and operational decisions. Major architecture decisions also have formal ADRs under `docs/adr/`.

## 2026-11-27 — Branch structure for greenfield repository
- **Context:** Initial repository had a single `master` branch (`744341a`), whereas `AGENTS.md` §1 R8 specifies merging phase branches (`phase/NN-name`) into `main`.
- **Options:** (a) Rename `master` to `main`; (b) Create `main` pointing to `744341a` alongside `master`, and branch `phase/00-spike` from `main`.
- **Choice:** Option (b) — created `main` at `744341a` without rewriting/deleting `master`, and branched `phase/00-spike` from `main`.
- **Consequences:** Preserves existing refs cleanly while strictly following R8 (`phase/00-spike` -> `main --no-ff`).
