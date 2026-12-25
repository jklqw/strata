# Contributing to Strata

Thank you for contributing to Strata. Before submitting changes, please read [AGENTS.md](AGENTS.md) and follow these rules:

## Development Environment
- Go version is pinned in `.tool-versions` and `go.mod`.
- Install local git hooks once after cloning:
  ```bash
  make hooks
  ```
- Run verification before every commit (`make lint` also runs `lint-integration` with `--build-tags=integration`):
  ```bash
  make lint test build
  ```

## Branching & Commits
- Work on phase branches (`phase/NN-name`), never directly on `main`.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`type(scope): subject`, subject <= 72 chars) and include `Plan-Commit: Sxxx` in the commit footer for planned tasks.
- Never commit secrets, credentials, or real host key files.

## Testing & Docs
- Unit tests travel with code; security-sensitive paths require negative tests.
- Privileged Linux tests are gated behind `STRATA_ITEST=1` and run inside the dev VM (`make vm-test`).
- API, CLI, configuration, and behavior changes must update `docs/`, `api/openapi.yaml`, and `README.md` in the same commit.
