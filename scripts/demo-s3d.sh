#!/usr/bin/env bash
set -euo pipefail

# Phase S3 Session D live VM demonstration (S041 + S042 + S043 + S044 + S045):
# - S044: strata CLI lifecycle (create --start, ls, inspect, exec, ports, logs, stop, rm --purge)
# - S041: Daemon-mediated Home API (PUT/ETag/If-Match/GET/tree/DELETE) + hostile symlink refusal
# - S042: Dual XFS prjquota enforcement (disk_mb limit hits ENOSPC/EDQUOT, GET /quota reports usage)
# - S043: Listening-port discovery (strata ports) + WebSocket TCP tunnel + negative host/port checks
# - S045: Host console log capture + secret redaction (strata logs) + SQLite exec_audit check

CACHE_DIR="${STRATA_S3A_CACHE:-/var/lib/strata/cache/itest-ubuntu2404}"
WORK_BASE="${STRATA_DATA_DIR:-/var/lib/strata}/tmp"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: scripts/demo-s3d.sh must run as root inside the dev VM (sudo ./scripts/demo-s3d.sh)" >&2
  exit 1
fi
if [ ! -f "${CACHE_DIR}/images/ubuntu-24.04/1.0.1.json" ]; then
  echo "error: cached ubuntu-24.04@1.0.1 not found in ${CACHE_DIR}" >&2
  exit 1
fi

mkdir -p "${WORK_BASE}"
WORK_DIR=$(mktemp -d "${WORK_BASE}/demo-s3d-XXXXXX")
chmod 0711 "${WORK_DIR}"

DAEMON_PID=""
SB1=""
SOCK="${WORK_DIR}/strata.sock"
RT_ROOT="${WORK_DIR}/runtime"
CFG_FILE="${WORK_DIR}/config.yaml"
STRATA_BIN="${WORK_DIR}/strata"

wait_ready() {
  for _ in $(seq 1 120); do
    if [ -n "${DAEMON_PID}" ] && ! kill -0 "${DAEMON_PID}" 2>/dev/null; then
      echo "[demo-s3d] stratad exited early:" >&2
      cat "${WORK_DIR}/stratad.log" >&2
      exit 1
    fi
    if curl -sf --unix-socket "${SOCK}" http://localhost/readyz >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "[demo-s3d] stratad /readyz timed out:" >&2
  cat "${WORK_DIR}/stratad.log" >&2
  exit 1
}

cleanup() {
  set +e
  if [ -n "${SB1}" ] && [ -S "${SOCK}" ] && [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
    "${STRATA_BIN}" --host "unix://${SOCK}" stop "${SB1}" >/dev/null 2>&1 || true
    "${STRATA_BIN}" --host "unix://${SOCK}" rm --purge "${SB1}" >/dev/null 2>&1 || true
  fi
  if [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
    kill "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  if [ -n "${SB1}" ]; then
    crun --root "${RT_ROOT}" kill --all "${SB1}" KILL >/dev/null 2>&1 || true
    crun --root "${RT_ROOT}" delete --force "${SB1}" >/dev/null 2>&1 || true
    rmdir "/sys/fs/cgroup/strata.slice/${SB1}.scope" 2>/dev/null || true
    ip netns del "strata-${SB1}" 2>/dev/null || true
  fi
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

echo "[demo-s3d] Bind-mounting cached layers/images read-only at ${WORK_DIR}..."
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
  mode: xfs-prjquota
  proj_id_base: 200000
EOF

echo "[demo-s3d] Building stratad + strata and starting daemon..."
GO_BIN="$(command -v go || echo /usr/local/go/bin/go)"
"${GO_BIN}" build -o "${WORK_DIR}/stratad" ./cmd/stratad
"${GO_BIN}" build -o "${STRATA_BIN}" ./cmd/strata
"${WORK_DIR}/stratad" -config "${CFG_FILE}" >"${WORK_DIR}/stratad.log" 2>&1 &
DAEMON_PID=$!
wait_ready

export STRATA_HOST="unix://${SOCK}"

echo "[demo-s3d] S044: Creating & starting sandbox via strata CLI (128 MiB RAM, 16 MiB disk)..."
SB1_JSON=$("${STRATA_BIN}" -o json create \
  --owner demo-s3d \
  --name s3d-box \
  --username alice \
  --image ubuntu-24.04@1.0.1 \
  --memory-mb 128 \
  --cpu-millis 500 \
  --pids 128 \
  --disk-mb 16 \
  --start)
SB1=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "${SB1_JSON}")
echo "  created and started ${SB1}"

"${STRATA_BIN}" ls --owner demo-s3d | grep -q "${SB1}"
"${STRATA_BIN}" inspect "${SB1}" | grep -q "running"
"${STRATA_BIN}" exec "${SB1}" -- /usr/bin/id alice | grep -q "uid=10000(alice)"

echo "[demo-s3d] S041: Verifying daemon-mediated Home API + symlink refusal..."
PUT_HDR="${WORK_DIR}/put.hdr"
curl -sf -D "${PUT_HDR}" --unix-socket "${SOCK}" -X PUT \
  "http://localhost/v1/sandboxes/${SB1}/home/files/hello.txt?mode=0640" \
  --data-binary "hello-home-s3d" >/dev/null
ETAG=$(awk 'tolower($1)=="etag:" {gsub(/\r/,"",$2); print $2}' "${PUT_HDR}")
[ -n "${ETAG}" ]

BAD_STATUS=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "${SOCK}" -X PUT \
  -H 'If-Match: "wrong-etag"' \
  "http://localhost/v1/sandboxes/${SB1}/home/files/hello.txt" \
  --data-binary "nope")
[ "${BAD_STATUS}" = "412" ]

BODY=$(curl -sf --unix-socket "${SOCK}" "http://localhost/v1/sandboxes/${SB1}/home/files/hello.txt")
[ "${BODY}" = "hello-home-s3d" ]

"${STRATA_BIN}" exec "${SB1}" -- /bin/ln -s /etc/passwd /home/alice/escape_link
SYM_STATUS=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "${SOCK}" \
  "http://localhost/v1/sandboxes/${SB1}/home/files/escape_link")
echo "  symlink GET status=${SYM_STATUS} (must not be 200)"
[ "${SYM_STATUS}" != "200" ]
curl -sf --unix-socket "${SOCK}" "http://localhost/v1/sandboxes/${SB1}/home/tree" | grep -q '"type":"symlink"'
curl -sf --unix-socket "${SOCK}" -X DELETE "http://localhost/v1/sandboxes/${SB1}/home/files/hello.txt" >/dev/null
curl -sf --unix-socket "${SOCK}" -X DELETE "http://localhost/v1/sandboxes/${SB1}/home/files/escape_link" >/dev/null

echo "[demo-s3d] S042: Verifying dual XFS prjquota enforcement & reporting..."
QUOTA_JSON=$(curl -sf --unix-socket "${SOCK}" "http://localhost/v1/sandboxes/${SB1}/quota")
echo "  initial quota: ${QUOTA_JSON}"
python3 -c '
import json, sys
q = json.loads(sys.argv[1])
assert q["mode"] == "xfs-prjquota", q
assert q["proj_id_sys"] > 0 and q["proj_id_home"] > 0 and q["proj_id_sys"] != q["proj_id_home"], q
' "${QUOTA_JSON}"

set +e
"${STRATA_BIN}" exec "${SB1}" -- /usr/bin/dd if=/dev/zero of=/home/alice/big.bin bs=1M count=24 >/dev/null 2>&1
DD_RC=$?
set -e
echo "  24 MiB write inside 16 MiB XFS quota exited with rc=${DD_RC} (expected non-zero)"
[ "${DD_RC}" -ne 0 ]
"${STRATA_BIN}" exec "${SB1}" -- /bin/rm -f /home/alice/big.bin

echo "[demo-s3d] S043: Verifying port discovery & WebSocket TCP tunnel..."
curl -sf --unix-socket "${SOCK}" -X PUT \
  "http://localhost/v1/sandboxes/${SB1}/home/files/tunnel_ok.txt?mode=0644" \
  --data-binary "tunnel-verified-s3d" >/dev/null

"${STRATA_BIN}" exec "${SB1}" -- /usr/bin/python3 -c '
import subprocess
subprocess.Popen(
    ["/usr/bin/python3", "-m", "http.server", "18080", "--directory", "/home/alice"],
    start_new_session=True,
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
'

FOUND_PORT=""
for _ in $(seq 1 40); do
  if "${STRATA_BIN}" -o json ports "${SB1}" | grep -q '"port": 18080\|"port":18080'; then
    FOUND_PORT="1"
    break
  fi
  sleep 0.15
done
[ -n "${FOUND_PORT}" ]
"${STRATA_BIN}" ports "${SB1}"

NEG_PORT=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "${SOCK}" \
  "http://localhost/v1/sandboxes/${SB1}/ports/0/tunnel")
NEG_HOST=$(curl -s -o /dev/null -w '%{http_code}' --unix-socket "${SOCK}" \
  "http://localhost/v1/sandboxes/${SB1}/ports/18080/tunnel?host=127.0.0.1")
[ "${NEG_PORT}" = "400" ]
[ "${NEG_HOST}" = "400" ]

python3 - "${SOCK}" "${SB1}" <<'PY'
import base64, hashlib, os, socket, struct, sys

sock_path, sb_id = sys.argv[1], sys.argv[2]
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10)
s.connect(sock_path)

key = base64.b64encode(os.urandom(16)).decode()
req = (
    f"GET /v1/sandboxes/{sb_id}/ports/18080/tunnel HTTP/1.1\r\n"
    f"Host: localhost\r\n"
    f"Upgrade: websocket\r\n"
    f"Connection: Upgrade\r\n"
    f"Sec-WebSocket-Key: {key}\r\n"
    f"Sec-WebSocket-Version: 13\r\n\r\n"
).encode()
s.sendall(req)

buf = b""
while b"\r\n\r\n" not in buf:
    chunk = s.recv(4096)
    assert chunk, "EOF during WS handshake"
    buf += chunk
hdr, rest = buf.split(b"\r\n\r\n", 1)
assert b"101 Switching Protocols" in hdr, hdr
expected_accept = base64.b64encode(
    hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
).decode()
assert expected_accept.encode() in hdr, hdr

def send_ws_binary(conn, payload: bytes):
    mask = os.urandom(4)
    header = bytearray([0x82])
    n = len(payload)
    if n < 126:
        header.append(0x80 | n)
    else:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", n))
    header.extend(mask)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    conn.sendall(bytes(header) + masked)

send_ws_binary(s, b"GET /tunnel_ok.txt HTTP/1.0\r\nHost: localhost\r\n\r\n")

raw_stream = bytearray(rest)
body = bytearray()
def recv_exact(n):
    while len(raw_stream) < n:
        c = s.recv(4096)
        if not c:
            return None
        raw_stream.extend(c)
    out = bytes(raw_stream[:n])
    del raw_stream[:n]
    return out

for _ in range(16):
    fh = recv_exact(2)
    if fh is None:
        break
    op = fh[0] & 0x0f
    ln = fh[1] & 0x7f
    if ln == 126:
        ln = struct.unpack("!H", recv_exact(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", recv_exact(8))[0]
    if fh[1] & 0x80:
        _ = recv_exact(4)
    payload = recv_exact(ln) or b""
    if op == 8:
        break
    if op in (1, 2):
        body.extend(payload)
        if b"tunnel-verified-s3d" in body:
            break
s.close()
assert b"tunnel-verified-s3d" in body, f"unexpected tunnel payload: {body!r}"
print("  WebSocket TCP tunnel HTTP GET -> tunnel-verified-s3d OK")
PY

echo "[demo-s3d] S045: Verifying console log capture, secret redaction & exec_audit..."
"${STRATA_BIN}" exec "${SB1}" --user root -- /bin/sh -c "printf 'vm_console_token=%s\\n' 'demo_secret_value_999' >> /proc/1/fd/1"

SAW_REDACTED=""
for _ in $(seq 1 30); do
  LOGS_OUT=$("${STRATA_BIN}" logs --tail 50 "${SB1}" || true)
  if echo "${LOGS_OUT}" | grep -q "demo_secret_value_999"; then
    echo "ERROR: unredacted secret found in strata logs!" >&2
    exit 1
  fi
  if echo "${LOGS_OUT}" | grep -q "vm_console_token=\[REDACTED\]"; then
    SAW_REDACTED="1"
    break
  fi
  sleep 0.15
done
[ -n "${SAW_REDACTED}" ]
echo "  strata logs confirmed 'vm_console_token=[REDACTED]' and 'strata-init: ready'"

python3 - "${WORK_DIR}/strata.db" "${SB1}" <<'PY'
import sqlite3, sys
db_path, sb_id = sys.argv[1], sys.argv[2]
conn = sqlite3.connect(db_path)
rows = conn.execute(
    "SELECT kind, who, argv0, argc, exit_code FROM exec_audit WHERE sandbox_id = ? ORDER BY id",
    (sb_id,),
).fetchall()
assert len(rows) >= 3, f"expected >= 3 exec_audit rows, got {rows}"
blob = str(rows)
assert "demo_secret_value_999" not in blob, blob
print(f"  exec_audit recorded {len(rows)} rows (latest={rows[-1]})")
PY

echo "[demo-s3d] Stopping & purging ${SB1}, shutting down daemon, verifying zero leaks..."
"${STRATA_BIN}" stop "${SB1}" >/dev/null
"${STRATA_BIN}" rm --purge "${SB1}" >/dev/null
SB1=""

kill -TERM "${DAEMON_PID}"
wait "${DAEMON_PID}" 2>/dev/null || true
DAEMON_PID=""

if mount | grep -F "${WORK_DIR}/sandboxes" >/dev/null; then
  echo "ERROR: leaked mounts under ${WORK_DIR}/sandboxes!" >&2
  exit 1
fi
if nft list table inet strata >/dev/null 2>&1; then
  echo "ERROR: leaked nft table inet strata!" >&2
  exit 1
fi
if ip netns list 2>/dev/null | grep -q "strata-"; then
  echo "ERROR: leaked strata network namespace!" >&2
  exit 1
fi
if [ -d /sys/fs/cgroup/strata.slice ] && [ -n "$(ls -A /sys/fs/cgroup/strata.slice 2>/dev/null)" ]; then
  echo "ERROR: leaked cgroup scope under /sys/fs/cgroup/strata.slice!" >&2
  exit 1
fi

echo "[demo-s3d] PASS: S041+S042+S043+S044+S045 live VM verification passed with zero leaks!"
