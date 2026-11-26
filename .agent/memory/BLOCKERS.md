# Blockers

Active blockers, workarounds/defaults chosen, and follow-up needed.

## B001 — Non-interactive root (`sudo`) unavailable on host
- **Observed:** 2026-11-27 (`sudo -n true` -> `sudo: a password is required`).
- **Impact:** Host-level privileged operations (e.g. `dnf install`, kernel-root `mount`, `nft`, `tc`, host XFS setup) cannot run unattended on the Fedora host directly.
- **Chosen default / mitigation:**
  - Install Go toolchain and dev linters/scanners user-locally (`~/.local/go`, `~/.local/bin`) if needed.
  - Use `/dev/kvm` (`crw-rw-rw-`) + QEMU/Lima/rootless virtualization for the Ubuntu 24.04 dev VM (`S004`) and privileged spike/integration tests.
