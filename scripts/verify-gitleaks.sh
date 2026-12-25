#!/usr/bin/env bash
set -euo pipefail

# Verify gitleaks rejects planted real-looking secrets outside the narrowly scoped
# test-vector allowlist in .gitleaks.toml (runs against an ephemeral temp tree).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CFG="${ROOT_DIR}/.gitleaks.toml"
GITLEAKS_BIN="${GITLEAKS:-gitleaks}"

if ! command -v "${GITLEAKS_BIN}" >/dev/null 2>&1; then
  echo "ERROR: ${GITLEAKS_BIN} not found in PATH" >&2
  exit 1
fi

if [[ "${1:-}" != "--negative-only" ]]; then
  "${GITLEAKS_BIN}" git --no-banner --config "${CFG}" "${ROOT_DIR}"
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "${tmpdir}"' EXIT

# Planted synthetic canary (split literals so no static signature triggers on this script).
fake_aws_id="AKIA"
fake_aws_id+="IOSFODNN7EXAMPLE"
fake_pat="ghp_"
fake_pat+="1234567890abcdefghijklmnopqrstuvwx99"

mkdir -p "${tmpdir}/internal/service" "${tmpdir}/internal/crypto/testdata"
cat > "${tmpdir}/internal/service/leak_canary.go" <<EOF
package service
const canaryKey = "${fake_pat}"
const canaryAWS = "${fake_aws_id}"
EOF

if "${GITLEAKS_BIN}" detect --no-git --no-banner --config "${CFG}" --source "${tmpdir}" >/dev/null 2>&1; then
  echo "FAIL: gitleaks failed to detect planted fake key in internal/service/leak_canary.go" >&2
  exit 1
fi

# Also confirm a non-vector secret even inside internal/crypto/testdata/vectors.json is STILL caught.
rm -f "${tmpdir}/internal/service/leak_canary.go"
cat > "${tmpdir}/internal/crypto/testdata/vectors.json" <<EOF
{
  "unexpected_live_token": "${fake_pat}"
}
EOF

if "${GITLEAKS_BIN}" detect --no-git --no-banner --config "${CFG}" --source "${tmpdir}" >/dev/null 2>&1; then
  echo "FAIL: gitleaks allowlist for vectors.json is too broad (missed unexpected token)" >&2
  exit 1
fi

echo "OK: gitleaks negative planted-key checks passed (allowlist is strictly scoped)"
