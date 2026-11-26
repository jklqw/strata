# Open Questions (Batched)

Questions from `AGENTS.md` Appendix D and any new questions discovered during execution, along with the safe default chosen so work continues unblocked.

1. **Privileged CI runner:** Is a self-hosted or nested-virt privileged CI runner available?
   - *Chosen default:* No -> CI runs lint, unit tests, cross-platform builds, and security scans; gated integration tests run in the dev VM (`make vm-test`) with a manual/dispatch workflow stub.
2. **Production OS / kernel:** Which kernel/OS will production use?
   - *Chosen default:* Ubuntu 24.04 LTS, kernel >= 6.1, cgroup v2, systemd.
3. **gVisor fallback:** Is `runsc` (gVisor) acceptable if `userns` + overlay UID mapping proves too fragile?
   - *Chosen default:* Yes, as an alternative runtime driver (to be evaluated in `S007`–`S008`, decided in `ADR-0001`).
4. **Data volume filesystem:** Is XFS (or ext4 with project quota) available for `STRATA_DATA_DIR`?
   - *Chosen default:* Yes (`xfs-prjquota` default for production; `soft-du` dev-only fallback with loud warning).
5. **Initial toolchains for v0.1:** Which toolchains are mandatory for v0.1?
   - *Chosen default:* `node-lts`, `python-3.12`, `go`, `jdk-21`, `rust`.
