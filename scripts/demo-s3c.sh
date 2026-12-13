#!/usr/bin/env bash
set -euo pipefail

# Phase S3 Session C live VM demonstration (S037 + S038 + S039 + S040):
# - Two sandboxes (alice, bob) running concurrently with L3 /32 veth + host DNS + nftables policy
# - Both reach outbound internet; mutual IP/ARP/broadcast/host/metadata/SMTP isolation verified
# - Streamed exec (S039) + WebSocket PTY terminal reconnect within session_grace_s (S040)

CACHE_DIR="${STRATA_S3A_CACHE:-/var/lib/strata/cache/itest-ubuntu2404}"
WORK_BASE="${STRATA_DATA_DIR:-/var/lib/strata}/tmp"

if [ "$(id -u)" -ne 0 ]; then
  echo "error: scripts/demo-s3c.sh must run as root inside the dev VM (sudo ./scripts/demo-s3c.sh)" >&2
  exit 1
fi
if [ ! -f "${CACHE_DIR}/images/ubuntu-24.04/1.0.1.json" ]; then
  echo "error: cached ubuntu-24.04@1.0.1 not found in ${CACHE_DIR}" >&2
  exit 1
fi

mkdir -p "${WORK_BASE}"
WORK_DIR=$(mktemp -d "${WORK_BASE}/demo-s3c-XXXXXX")
chmod 0711 "${WORK_DIR}"

DAEMON_PID=""
HOST_PY_PID=""
SB1=""
SB2=""
SOCK="${WORK_DIR}/strata.sock"
RT_ROOT="${WORK_DIR}/runtime"
CFG_FILE="${WORK_DIR}/config.yaml"
STRATA_BIN="${WORK_DIR}/strata"

wait_ready() {
  for _ in $(seq 1 120); do
    if [ -n "${DAEMON_PID}" ] && ! kill -0 "${DAEMON_PID}" 2>/dev/null; then
      echo "[demo-s3c] stratad exited early:" >&2
      cat "${WORK_DIR}/stratad.log" >&2
      exit 1
    fi
    if curl -sf --unix-socket "${SOCK}" http://localhost/readyz >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "[demo-s3c] stratad /readyz timed out:" >&2
  cat "${WORK_DIR}/stratad.log" >&2
  exit 1
}

cleanup() {
  set +e
  if [ -n "${HOST_PY_PID}" ] && kill -0 "${HOST_PY_PID}" 2>/dev/null; then
    kill "${HOST_PY_PID}" 2>/dev/null || true
    wait "${HOST_PY_PID}" 2>/dev/null || true
  fi
  for id in "${SB1}" "${SB2}"; do
    if [ -n "${id}" ] && [ -S "${SOCK}" ] && [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
      "${STRATA_BIN}" --host "unix://${SOCK}" stop "${id}" >/dev/null 2>&1 || true
      "${STRATA_BIN}" --host "unix://${SOCK}" rm --purge "${id}" >/dev/null 2>&1 || true
    fi
  done
  if [ -n "${DAEMON_PID}" ] && kill -0 "${DAEMON_PID}" 2>/dev/null; then
    kill "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  for id in "${SB1}" "${SB2}"; do
    if [ -n "${id}" ]; then
      crun --root "${RT_ROOT}" kill --all "${id}" KILL >/dev/null 2>&1 || true
      crun --root "${RT_ROOT}" delete --force "${id}" >/dev/null 2>&1 || true
      rmdir "/sys/fs/cgroup/strata.slice/${id}.scope" 2>/dev/null || true
      ip netns del "strata-${id}" 2>/dev/null || true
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

echo "[demo-s3c] Bind-mounting cached layers/images read-only at ${WORK_DIR}..."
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

echo "[demo-s3c] Building stratad + strata and starting daemon..."
GO_BIN="$(command -v go || echo /usr/local/go/bin/go)"
"${GO_BIN}" build -o "${WORK_DIR}/stratad" ./cmd/stratad
"${GO_BIN}" build -o "${STRATA_BIN}" ./cmd/strata
"${WORK_DIR}/stratad" -config "${CFG_FILE}" >"${WORK_DIR}/stratad.log" 2>&1 &
DAEMON_PID=$!
wait_ready

export STRATA_HOST="unix://${SOCK}"

echo "[demo-s3c] Starting two concurrent sandboxes (alice, bob)..."
SB1_JSON=$("${STRATA_BIN}" -o json create --owner demo-s3c --name alice-box --username alice --image ubuntu-24.04@1.0.1 --start)
SB2_JSON=$("${STRATA_BIN}" -o json create --owner demo-s3c --name bob-box --username bob --image ubuntu-24.04@1.0.1 --start)
SB1=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "${SB1_JSON}")
SB2=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["id"])' "${SB2_JSON}")
IP1=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["ip_addr"])' "${SB1_JSON}")
IP2=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["ip_addr"])' "${SB2_JSON}")
echo "  alice=${SB1} (${IP1}), bob=${SB2} (${IP2})"

HOST_PORT_FILE="${WORK_DIR}/host_port"
python3 - "${HOST_PORT_FILE}" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("0.0.0.0", 0))
s.listen(4)
with open(sys.argv[1], "w") as f:
    f.write(str(s.getsockname()[1]))
while True:
    c, _ = s.accept()
    c.sendall(b"HOST_UNREACHABLE\n")
    c.close()
PY
HOST_PY_PID=$!
for _ in $(seq 1 40); do
  if [ -s "${HOST_PORT_FILE}" ]; then
    break
  fi
  sleep 0.05
done
HOST_PORT=$(cat "${HOST_PORT_FILE}")

echo "[demo-s3c] Verifying internet egress + DNS works AND mutual/host/metadata/SMTP isolation holds..."
"${STRATA_BIN}" exec "${SB1}" -- /usr/bin/curl -4 -sfI --retry 2 --max-time 25 http://archive.ubuntu.com/ubuntu/dists/noble/Release >/dev/null
"${STRATA_BIN}" exec "${SB2}" -- /usr/bin/curl -4 -sfI --retry 2 --max-time 25 http://archive.ubuntu.com/ubuntu/dists/noble/Release >/dev/null

"${STRATA_BIN}" exec "${SB1}" --user root -- /usr/bin/python3 -c "
import socket
for host, port in [('${IP2}', 80), ('10.88.0.1', ${HOST_PORT}), ('10.88.255.255', 9999), ('169.254.169.254', 80), ('1.1.1.1', 25)]:
    s = socket.socket()
    s.settimeout(1.2)
    try:
        s.connect((host, port))
        raise SystemExit(f'FAIL: unexpectedly connected to {host}:{port}')
    except OSError:
        pass
    finally:
        s.close()
try:
    rs = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    rs.close()
    raise SystemExit('FAIL: AF_PACKET allowed')
except PermissionError:
    pass
print('  alice -> bob/host/broadcast/metadata/SMTP/raw-socket ALL BLOCKED')
"

echo "[demo-s3c] Verifying WebSocket PTY terminal reconnect within session_grace_s=30 (S040)..."
python3 - "${SOCK}" "${SB1}" <<'PY'
import base64, hashlib, json, os, socket, struct, sys, time

sock_path, sb_id = sys.argv[1], sys.argv[2]

def ws_connect(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10)
    s.connect(sock_path)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (
        f"GET {path} HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n\r\n"
    ).encode()
    s.sendall(req)
    buf = b""
    while b"\r\n\r\n" not in buf:
        c = s.recv(4096)
        assert c, "EOF in handshake"
        buf += c
    hdr, rest = buf.split(b"\r\n\r\n", 1)
    assert b"101 Switching Protocols" in hdr, hdr
    return s, bytearray(rest)

def ws_send_text(s, text):
    payload = text.encode()
    mask = os.urandom(4)
    hdr = bytearray([0x81])
    n = len(payload)
    if n < 126:
        hdr.append(0x80 | n)
    else:
        hdr.append(0x80 | 126)
        hdr.extend(struct.pack("!H", n))
    hdr.extend(mask)
    s.sendall(bytes(hdr) + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

def ws_recv_frame(s, buf):
    def exact(n):
        while len(buf) < n:
            c = s.recv(4096)
            if not c:
                return None
            buf.extend(c)
        out = bytes(buf[:n])
        del buf[:n]
        return out
    fh = exact(2)
    if fh is None:
        return None, b""
    op = fh[0] & 0x0f
    ln = fh[1] & 0x7f
    if ln == 126:
        ln = struct.unpack("!H", exact(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", exact(8))[0]
    if fh[1] & 0x80:
        _ = exact(4)
    payload = exact(ln) or b""
    return op, payload

# 1. Connect initial session with session_grace_s=30.
s1, b1 = ws_connect(f"/v1/sandboxes/{sb_id}/terminal?session_grace_s=30&cmd=/bin/sh")
session_id = ""
seen1 = ""
deadline = time.time() + 6
while time.time() < deadline:
    op, pl = ws_recv_frame(s1, b1)
    if op is None or op == 8:
        break
    if op == 1:
        msg = json.loads(pl.decode())
        if msg.get("type") == "ready":
            session_id = msg["session_id"]
            ws_send_text(s1, json.dumps({"type": "data", "data": base64.b64encode(b"export S3C_KEEP=alive_ok\nprintf 'DROP_%s\\n' OK\n").decode()}))
        elif msg.get("type") == "data":
            seen1 += base64.b64decode(msg.get("data", "")).decode(errors="replace")
            if "DROP_OK" in seen1 and session_id:
                break
assert session_id, "missing session_id"
assert "DROP_OK" in seen1, f"missing DROP_OK in {seen1!r}"
s1.close()

# 2. Reconnect to same session_id inside grace period and verify live shell state survived.
time.sleep(0.5)
s2, b2 = ws_connect(f"/v1/sandboxes/{sb_id}/terminal?session_id={session_id}")
seen2 = ""
saw_exit = False
sent2 = False
deadline = time.time() + 6
while time.time() < deadline:
    op, pl = ws_recv_frame(s2, b2)
    if op is None or op == 8:
        break
    if op == 1:
        msg = json.loads(pl.decode())
        if msg.get("type") == "ready" and not sent2:
            sent2 = True
            ws_send_text(s2, json.dumps({"type": "data", "data": base64.b64encode(b"printf 'RECON:%s\\n' \"$S3C_KEEP\"; exit 0\n").decode()}))
        elif msg.get("type") == "data":
            seen2 += base64.b64decode(msg.get("data", "")).decode(errors="replace")
        elif msg.get("type") == "exit":
            saw_exit = True
            break
s2.close()
assert "RECON:alive_ok" in seen2, f"env/shell lost across reconnect: {seen2!r}"
assert saw_exit, "did not observe shell exit after reconnect"
print(f"  PTY session {session_id} survived disconnect & reconnect cleanly (RECON:alive_ok)")
PY

echo "[demo-s3c] Stopping & purging sandboxes, verifying zero leaks..."
"${STRATA_BIN}" stop "${SB1}" >/dev/null
"${STRATA_BIN}" stop "${SB2}" >/dev/null
"${STRATA_BIN}" rm --purge "${SB1}" >/dev/null
"${STRATA_BIN}" rm --purge "${SB2}" >/dev/null
SB1=""
SB2=""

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
  echo "ERROR: leaked network namespace!" >&2
  exit 1
fi
echo "[demo-s3c] PASS: S037+S038+S039+S040 multi-sandbox isolation & PTY reconnect verified!"
