#!/usr/bin/env bash
set -euo pipefail

# Phase S3 Session B live VM demonstration (S034 + S035 + S036):
# - Verifies strata-init PID 1, alice UID & passwordless sudo, and apt-get inside ubuntu-24.04@1.0.1
# - Exercises cgroup v2 limits, Pause/Resume (cgroup.freeze), live PATCH limits, and OOM -> SSE sandbox.oom
# - Simulates kill -9 stratad with sb1 running and sb2 mid-start; proves startup Reconcile keeps sb1 alive
#   and unwinds sb2 cleanly to stopped with zero leaked mounts or cgroup scopes.

CACHE_DIR="${STRATA_S3A_CACHE:-/var/lib/strata/cache/itest-ubuntu2404}"
WORK_BASE="${STRATA_DATA_DIR:-/var/lib/strata}/tmp"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: scripts/demo-s3b.sh must run as root inside the dev VM (sudo ./scripts/demo-s3b.sh)" >&2
  exit 1
fi
if [ ! -f "${CACHE_DIR}/images/ubuntu-24.04/1.0.1.json" ]; then
  echo "error: cached ubuntu-24.04@1.0.1 not found in ${CACHE_DIR}" >&2
  exit 1
fi

mkdir -p "${WORK_BASE}"
WORK_DIR=$(mktemp -d "${WORK_BASE}/demo-s3b-XXXXXX")
chmod 0711 "${WORK_DIR}"

DAEMON_PID=""
SB1=""
SB2=""
SOCK="${WORK_DIR}/strata.sock"
RT_ROOT="${WORK_DIR}/runtime"
CFG_FILE="${WORK_DIR}/config.yaml"

wait_ready() {
  for _ in $(seq 1 120); do
    if [ -n "${DAEMON_PID}" ] && ! kill -0 "${DAEMON_PID}" 2>/dev/null; then
      echo "[demo-s3b] stratad exited early:" >&2
      cat "${WORK_DIR}/stratad.log" >&2
      exit 1
    fi
    if curl -sf --unix-socket "${SOCK}" http://localhost/readyz >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "[demo-s3b] stratad /readyz timed out:" >&2
  cat "${WORK_DIR}/stratad.log" >&2
  exit 1
}

cleanup() {
  set +e
  if [ -n "${SB1}" ] && [ -S "${SOCK}" ] && [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
    curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SB1}:stop" >/dev/null 2>&1 || true
    curl -sf --unix-socket "${SOCK}" -X DELETE "http://localhost/v1/sandboxes/${SB1}?purge=true" >/dev/null 2>&1 || true
  fi
  if [ -n "${SB2}" ] && [ -S "${SOCK}" ] && [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
    curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SB2}:stop" >/dev/null 2>&1 || true
    curl -sf --unix-socket "${SOCK}" -X DELETE "http://localhost/v1/sandboxes/${SB2}?purge=true" >/dev/null 2>&1 || true
  fi
  if [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
    kill "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  for id in "${SB1}" "${SB2}"; do
    if [ -n "${id}" ]; then
      crun --root "${RT_ROOT}" kill --all "${id}" KILL >/dev/null 2>&1 || true
      crun --root "${RT_ROOT}" delete --force "${id}" >/dev/null 2>&1 || true
      rmdir "/sys/fs/cgroup/strata.slice/${id}.scope" 2>/dev/null || true
    fi
  done
  rmdir /sys/fs/cgroup/strata.slice 2>/dev/null || true
  if [ -d "${WORK_DIR}/sandboxes" ]; then
    mount | awk -v p="${WORK_DIR}/sandboxes" 'index($3, p)==1 {print $3}' | sort -r | while read -r mp; do
      umount "${mp}" 2>/dev/null || umount -l "${mp}" 2>/dev/null || true
    done
  fi
  umount "${WORK_DIR}/images" 2>/dev/null || umount -l "${WORK_DIR}/images" 2>/dev/null || true
  umount "${WORK_DIR}/layers" 2>/dev/null || umount -l "${WORK_DIR}/layers" 2>/dev/null || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "[demo-s3b] Bind-mounting cached layers/images read-only at ${WORK_DIR}..."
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

echo "[demo-s3b] Building & starting stratad..."
GO_BIN="$(command -v go || echo /usr/local/go/bin/go)"
"${GO_BIN}" build -o "${WORK_DIR}/stratad" ./cmd/stratad
"${WORK_DIR}/stratad" -config "${CFG_FILE}" >"${WORK_DIR}/stratad.log" 2>&1 &
DAEMON_PID=$!
wait_ready

echo "[demo-s3b] Creating & starting sb1 (64 MiB RAM limit, pids=32, ubuntu-24.04@1.0.1)..."
SB1_JSON=$(curl -sf --unix-socket "${SOCK}" -X POST http://localhost/v1/sandboxes \
  -H 'Content-Type: application/json' \
  -d '{"owner_id":"demo-s3b","name":"s3b-live","username":"alice","image":"ubuntu-24.04@1.0.1","limits":{"memory_mb":64,"cpu_millis":500,"cpu_burst_millis":1000,"pids":32,"disk_mb":1024}}')
SB1=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "${SB1_JSON}")
curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SB1}:start" >/dev/null

echo "[demo-s3b] Verifying S034 strata-init PID 1, alice user, sudo -n, and apt-get:"
if ! crun --root "${RT_ROOT}" exec "${SB1}" /usr/bin/head -n 1 /proc/1/comm; then
  crun --root "${RT_ROOT}" state "${SB1}" >&2 || true
  ls -la "${RT_ROOT}/${SB1}" >&2 || true
  cat "${WORK_DIR}/stratad.log" >&2 || true
  exit 1
fi
crun --root "${RT_ROOT}" exec "${SB1}" /usr/bin/id alice
crun --root "${RT_ROOT}" exec --user 10000:10000 "${SB1}" /usr/bin/sudo -n /usr/bin/id
crun --root "${RT_ROOT}" exec "${SB1}" /usr/bin/apt-get --version | head -n 1

SCOPE="/sys/fs/cgroup/strata.slice/${SB1}.scope"
echo "[demo-s3b] Cgroup v2 files for ${SB1}:"
echo "  memory.max=$(cat "${SCOPE}/memory.max") pids.max=$(cat "${SCOPE}/pids.max") cpu.max=$(cat "${SCOPE}/cpu.max")"

echo "[demo-s3b] Testing Pause / Resume (cgroup.freeze)..."
curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SB1}:pause" >/dev/null
echo "  after :pause -> cgroup.freeze=$(cat "${SCOPE}/cgroup.freeze")"
[ "$(cat "${SCOPE}/cgroup.freeze")" = "1" ]
curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SB1}:resume" >/dev/null
echo "  after :resume -> cgroup.freeze=$(cat "${SCOPE}/cgroup.freeze")"
[ "$(cat "${SCOPE}/cgroup.freeze")" = "0" ]

echo "[demo-s3b] Testing live PATCH memory limit update (64 -> 32 MiB) & OOM SSE event..."
curl -sf --unix-socket "${SOCK}" -X PATCH "http://localhost/v1/sandboxes/${SB1}" \
  -H 'Content-Type: application/json' \
  -d '{"limits":{"memory_mb":32,"cpu_millis":500,"cpu_burst_millis":1000,"pids":32,"disk_mb":1024}}' >/dev/null
echo "  updated memory.max=$(cat "${SCOPE}/memory.max")"

crun --root "${RT_ROOT}" exec "${SB1}" /usr/bin/python3 -c 'buf = bytearray(64 * 1024 * 1024); buf[::4096] = b"\x01" * (len(buf) // 4096)' >/dev/null 2>&1 || true
sleep 0.5
curl -sN --max-time 2 --unix-socket "${SOCK}" "http://localhost/v1/events?after=0&sandbox_id=${SB1}&type=sandbox.oom" >"${WORK_DIR}/oom.sse" || true
OOM_LINE=$(grep -m1 '"type":"sandbox.oom"' "${WORK_DIR}/oom.sse" || true)
echo "  SSE sandbox.oom check: ${OOM_LINE}"
if [ -z "${OOM_LINE}" ]; then
  echo "ERROR: expected sandbox.oom SSE event!" >&2
  cat "${WORK_DIR}/oom.sse" >&2 || true
  exit 1
fi

echo "[demo-s3b] Restarting sb1 after OOM (POST :restart)..."
curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SB1}:restart" >/dev/null
crun --root "${RT_ROOT}" exec "${SB1}" /usr/bin/id

echo "[demo-s3b] Testing kill -9 stratad + startup Reconcile (sb1 survives, sb2 mid-start unwinds)..."
SB2_JSON=$(curl -sf --unix-socket "${SOCK}" -X POST http://localhost/v1/sandboxes \
  -H 'Content-Type: application/json' \
  -d '{"owner_id":"demo-s3b","name":"s3b-midstart","username":"bob","image":"ubuntu-24.04@1.0.1"}')
SB2=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "${SB2_JSON}")

curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SB2}:start" >/dev/null 2>&1 &
START_BG=$!

SB2_STATE_FILE="${WORK_DIR}/sandboxes/${SB2}/state.json"
for _ in $(seq 1 1000); do
  if [ -f "${SB2_STATE_FILE}" ] && grep -q '"starting"' "${SB2_STATE_FILE}"; then
    sleep 0.02
    break
  fi
  sleep 0.002
done

kill -9 "${DAEMON_PID}"
wait "${DAEMON_PID}" 2>/dev/null || true
wait "${START_BG}" 2>/dev/null || true
DAEMON_PID=""

echo "  sb1 status while stratad is dead:"
crun --root "${RT_ROOT}" state "${SB1}" | python3 -c 'import json,sys; d=json.load(sys.stdin); print("  -> container", d["id"], "status=" + str(d["status"]), "pid=" + str(d["pid"]))'

echo "[demo-s3b] Restarting stratad (synchronous startup Reconcile)..."
"${WORK_DIR}/stratad" -config "${CFG_FILE}" >>"${WORK_DIR}/stratad.log" 2>&1 &
DAEMON_PID=$!
wait_ready

SB1_AFTER=$(curl -sf --unix-socket "${SOCK}" "http://localhost/v1/sandboxes/${SB1}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["state"])')
SB2_AFTER=$(curl -sf --unix-socket "${SOCK}" "http://localhost/v1/sandboxes/${SB2}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["state"])')
echo "  after reconcile: sb1=${SB1_AFTER} (want running), sb2=${SB2_AFTER} (want stopped)"
[ "${SB1_AFTER}" = "running" ]
[ "${SB2_AFTER}" = "stopped" ]
crun --root "${RT_ROOT}" exec "${SB1}" /usr/bin/id >/dev/null

if mount | grep -F "${SB2}" >/dev/null; then
  echo "ERROR: leaked mount for sb2 after reconcile!" >&2
  exit 1
fi
if [ -d "/sys/fs/cgroup/strata.slice/${SB2}.scope" ]; then
  echo "ERROR: leaked cgroup scope for sb2 after reconcile!" >&2
  exit 1
fi

echo "[demo-s3b] Stopping & purging sandboxes..."
curl -sf --unix-socket "${SOCK}" -X POST "http://localhost/v1/sandboxes/${SB1}:stop" >/dev/null
curl -sf --unix-socket "${SOCK}" -X DELETE "http://localhost/v1/sandboxes/${SB1}?purge=true" >/dev/null
curl -sf --unix-socket "${SOCK}" -X DELETE "http://localhost/v1/sandboxes/${SB2}?purge=true" >/dev/null
SB1=""
SB2=""

kill -TERM "${DAEMON_PID}"
wait "${DAEMON_PID}" 2>/dev/null || true
DAEMON_PID=""

if mount | grep -F "${WORK_DIR}/sandboxes" >/dev/null; then
  echo "ERROR: leftover mounts under ${WORK_DIR}/sandboxes!" >&2
  exit 1
fi
echo "[demo-s3b] PASS: S034+S035+S036 full live VM lifecycle, cgroup OOM, and kill -9 crash recovery verified!"
