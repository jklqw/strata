#!/usr/bin/env bash
set -euo pipefail

# Phase S3 Session A live VM demonstration:
# Boots stratad against an isolated XFS data directory backed by cached ubuntu-24.04@1.0.1 + go,
# creates and starts a sandbox over the HTTP API, proves userns UID mapping + upper ownership +
# seccomp enforcement + base layer immutability via crun exec, and cleanly stops & purges.

CACHE_DIR="${STRATA_S3A_CACHE:-/var/lib/strata/cache/itest-ubuntu2404}"
WORK_BASE="${STRATA_DATA_DIR:-/var/lib/strata}/tmp"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: scripts/demo-s3a.sh must run as root inside the dev VM (sudo ./scripts/demo-s3a.sh)" >&2
  exit 1
fi
if [ ! -f "${CACHE_DIR}/images/ubuntu-24.04/1.0.1.json" ]; then
  echo "error: cached ubuntu-24.04@1.0.1 not found in ${CACHE_DIR}" >&2
  exit 1
fi

mkdir -p "${WORK_BASE}"
WORK_DIR=$(mktemp -d "${WORK_BASE}/demo-s3a-XXXXXX")
chmod 0711 "${WORK_DIR}"

DAEMON_PID=""
SANDBOX_ID=""
SOCK="${WORK_DIR}/strata.sock"
RT_ROOT="${WORK_DIR}/runtime"
CFG_FILE="${WORK_DIR}/config.yaml"

cleanup() {
  set +e
  if [ -n "${SANDBOX_ID}" ] && [ -S "${SOCK}" ]; then
    curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SANDBOX_ID}:stop" >/dev/null 2>&1 || true
    curl -sf --unix-socket "${SOCK}" -X DELETE "http://localhost/v1/sandboxes/${SANDBOX_ID}?purge=true" >/dev/null 2>&1 || true
  fi
  if [ -n "${DAEMON_PID}" ]; then
    kill "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  umount "${WORK_DIR}/images" 2>/dev/null || umount -l "${WORK_DIR}/images" 2>/dev/null || true
  umount "${WORK_DIR}/layers" 2>/dev/null || umount -l "${WORK_DIR}/layers" 2>/dev/null || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "[demo-s3a] Bind-mounting cached layers/images read-only at ${WORK_DIR}..."
mkdir -p "${WORK_DIR}/layers" "${WORK_DIR}/images" "${WORK_DIR}/tmp" "${RT_ROOT}"
chmod 0755 "${WORK_DIR}/layers" "${WORK_DIR}/images"
chmod 0700 "${WORK_DIR}/tmp" "${RT_ROOT}"
mount --bind "${CACHE_DIR}/layers" "${WORK_DIR}/layers"
mount -o remount,ro,bind "${WORK_DIR}/layers"
mount --bind "${CACHE_DIR}/images" "${WORK_DIR}/images"
mount -o remount,ro,bind "${WORK_DIR}/images"

cat > "${CFG_FILE}" <<EOF
data_dir: ${WORK_DIR}
listen:
  unix: ${SOCK}
  unix_group: ""
runtime:
  driver: crun
  root: ${RT_ROOT}
quota:
  mode: soft-du
EOF

echo "[demo-s3a] Building & starting stratad..."
GO_BIN="$(command -v go || echo /usr/local/go/bin/go)"
"${GO_BIN}" build -o "${WORK_DIR}/stratad" ./cmd/stratad
"${WORK_DIR}/stratad" -config "${CFG_FILE}" >"${WORK_DIR}/stratad.log" 2>&1 &
DAEMON_PID=$!

for _ in $(seq 1 120); do
  if ! kill -0 "${DAEMON_PID}" 2>/dev/null; then
    echo "[demo-s3a] stratad exited early:" >&2
    cat "${WORK_DIR}/stratad.log" >&2
    exit 1
  fi
  if curl -sf --unix-socket "${SOCK}" http://localhost/readyz >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
if ! curl -sf --unix-socket "${SOCK}" http://localhost/readyz >/dev/null; then
  echo "[demo-s3a] stratad /readyz timed out:" >&2
  cat "${WORK_DIR}/stratad.log" >&2
  exit 1
fi

echo "[demo-s3a] Creating sandbox (ubuntu-24.04@1.0.1 + go)..."
CREATE_JSON=$(curl -sf --unix-socket "${SOCK}" -X POST http://localhost/v1/sandboxes \
  -H 'Content-Type: application/json' \
  -d '{"owner_id":"demo","name":"demo-s3a","username":"alice","image":"ubuntu-24.04@1.0.1","toolchains":["go"]}')
SANDBOX_ID=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "${CREATE_JSON}")
UID_BASE=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["userns_uid_base"])' "${CREATE_JSON}")
echo "[demo-s3a] Created sandbox ${SANDBOX_ID} with uid_base=${UID_BASE}"

echo "[demo-s3a] Starting sandbox..."
curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SANDBOX_ID}:start" >/dev/null

echo "[demo-s3a] Checking container identity, uid_map & apt-get:"
crun --root "${RT_ROOT}" exec "${SANDBOX_ID}" /usr/bin/id
crun --root "${RT_ROOT}" exec "${SANDBOX_ID}" /bin/cat /proc/self/uid_map
crun --root "${RT_ROOT}" exec "${SANDBOX_ID}" /usr/bin/apt-get --version | head -n 1
crun --root "${RT_ROOT}" exec "${SANDBOX_ID}" /opt/strata/toolchains/go/bin/go version

echo "[demo-s3a] Verifying seccomp blocks unshare inside container:"
if crun --root "${RT_ROOT}" exec "${SANDBOX_ID}" /usr/bin/unshare --mount /bin/true 2>/dev/null; then
  echo "ERROR: unshare unexpectedly succeeded inside seccomp sandbox!" >&2
  exit 1
fi
echo "  -> unshare blocked as expected"

echo "[demo-s3a] Writing /strata-demo-proof inside container and verifying host upper ownership:"
crun --root "${RT_ROOT}" exec "${SANDBOX_ID}" /usr/bin/install -m 0644 /etc/hostname /strata-demo-proof
HOST_UID_GID=$(stat -c '%u:%g' "${WORK_DIR}/sandboxes/${SANDBOX_ID}/upper/strata-demo-proof")
echo "  -> upper/strata-demo-proof host uid:gid = ${HOST_UID_GID} (expected ${UID_BASE}:${UID_BASE})"
[ "${HOST_UID_GID}" = "${UID_BASE}:${UID_BASE}" ]
if ls "${WORK_DIR}"/layers/*/diff/strata-demo-proof >/dev/null 2>&1; then
  echo "ERROR: proof file mutated immutable layer!" >&2
  exit 1
fi
echo "  -> immutable base & toolchain layers untouched"

echo "[demo-s3a] Stopping & purging sandbox..."
curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SANDBOX_ID}:stop" >/dev/null
curl -sf --unix-socket "${SOCK}" -X DELETE "http://localhost/v1/sandboxes/${SANDBOX_ID}?purge=true" >/dev/null
SANDBOX_ID=""

echo "[demo-s3a] Checking zero leftover sandbox mounts under ${WORK_DIR}/sandboxes:"
if mount | grep -F "${WORK_DIR}/sandboxes" >/dev/null; then
  mount | grep -F "${WORK_DIR}/sandboxes" >&2
  exit 1
fi
echo "[demo-s3a] PASS: full S3A sandbox start/exec/isolation/stop/purge cycle clean!"
