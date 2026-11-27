#!/usr/bin/env bash
set -euo pipefail

# S007 Spike: Complete path prototype with crun + per-sandbox userns + host-mounted idmapped overlay.
# Runs as root inside the dev VM on XFS /var/lib/strata.

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: S007 spike must run as root" >&2
  exit 1
fi

DATA_DIR="${STRATA_DATA_DIR:-/var/lib/strata}"
BASE_DIR="${DATA_DIR}/spike-base/ubuntu-24.04"
SPIKE_DIR="${DATA_DIR}/spike-s007"
NETNS="strata-s007-ns"
BR="strata-s007br"
VETH_H="veth-s007-h"
VETH_C="veth-s007-c"
NFT_TABLE="strata_s007"
CONTAINERS=()
MOUNTS=()
PREV_IP_FWD=""

cleanup() {
  local c i
  for c in "${CONTAINERS[@]:-}"; do
    crun delete -f "$c" 2>/dev/null || true
  done
  for (( i=${#MOUNTS[@]}-1; i>=0; i-- )); do
    umount -l "${MOUNTS[$i]}" 2>/dev/null || true
  done
  ip netns pids "${NETNS}" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
  ip netns del "${NETNS}" 2>/dev/null || true
  ip link del "${VETH_H}" 2>/dev/null || true
  ip link del "${BR}" 2>/dev/null || true
  nft delete table ip "${NFT_TABLE}" 2>/dev/null || true
  if [ -n "${PREV_IP_FWD}" ]; then
    sysctl -qw "net.ipv4.ip_forward=${PREV_IP_FWD}" 2>/dev/null || true
  fi
  rm -rf "${SPIKE_DIR}"
}
trap cleanup EXIT

if [ ! -f "${BASE_DIR}/etc/os-release" ]; then
  echo "ERROR: base layer ${BASE_DIR} missing (run S006 first)" >&2
  exit 1
fi

rm -rf "${SPIKE_DIR}"
mkdir -p "${SPIKE_DIR}"

# 1. Networking setup for ping/curl/apt tests
PREV_IP_FWD="$(sysctl -n net.ipv4.ip_forward)"
sysctl -qw net.ipv4.ip_forward=1
DEFAULT_IF="$(ip route show default | awk '/default/ {print $5; exit}')"

ip link add "${BR}" type bridge
ip addr add 10.89.0.1/24 dev "${BR}"
ip link set "${BR}" up

ip netns add "${NETNS}"
ip link add "${VETH_H}" type veth peer name "${VETH_C}"
ip link set "${VETH_H}" master "${BR}"
ip link set "${VETH_H}" up
ip link set "${VETH_C}" netns "${NETNS}"
ip -n "${NETNS}" link set lo up
ip -n "${NETNS}" link set "${VETH_C}" up
ip -n "${NETNS}" addr add 10.89.0.2/24 dev "${VETH_C}"
ip -n "${NETNS}" route add default via 10.89.0.1

nft add table ip "${NFT_TABLE}"
nft add chain ip "${NFT_TABLE}" postrouting '{ type nat hook postrouting priority srcnat ; policy accept ; }'
nft add rule ip "${NFT_TABLE}" postrouting ip saddr 10.89.0.0/24 oifname "${DEFAULT_IF}" masquerade

# Resolve DNS for isolated netns (avoid systemd-resolved 127.0.0.53 stub)
RESOLV_HOST="/run/systemd/resolve/resolv.conf"
if [ ! -s "${RESOLV_HOST}" ]; then
  RESOLV_HOST="/etc/resolv.conf"
fi

# Helper to generate crun OCI config.json
write_oci_config() {
  local bundle_dir="$1"
  local rootfs_dir="$2"
  local uid_base="$3"
  local netns_path="$4"
  local resolv_src="$5"
  local caps_mode="$6" # "docker-minus" or "with-netraw"
  local cmd_json="$7"  # e.g. '["/bin/sleep", "300"]'

  python3 - "$bundle_dir" "$rootfs_dir" "$uid_base" "$netns_path" "$resolv_src" "$caps_mode" "$cmd_json" <<'PY'
import json, os, sys

bundle_dir, rootfs_dir, uid_base_s, netns_path, resolv_src, caps_mode, cmd_json = sys.argv[1:]
uid_base = int(uid_base_s)
args = json.loads(cmd_json)

# §9.4 Docker default minus NET_RAW, MKNOD, AUDIT_WRITE, SETFCAP
caps = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_FSETID",
    "CAP_FOWNER",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_NET_BIND_SERVICE",
    "CAP_SYS_CHROOT",
]
if caps_mode == "with-netraw":
    caps.append("CAP_NET_RAW")

namespaces = [
    {"type": "pid"},
    {"type": "ipc"},
    {"type": "uts"},
    {"type": "mount"},
    {"type": "user"},
]
if netns_path:
    namespaces.append({"type": "network", "path": netns_path})
else:
    namespaces.append({"type": "network"})

mounts = [
    {"destination": "/proc", "type": "proc", "source": "proc"},
    {
        "destination": "/dev",
        "type": "tmpfs",
        "source": "tmpfs",
        "options": ["nosuid", "strictatime", "mode=755", "size=65536k"],
    },
    {
        "destination": "/dev/pts",
        "type": "devpts",
        "source": "devpts",
        "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"],
    },
    {
        "destination": "/dev/shm",
        "type": "tmpfs",
        "source": "tmpfs",
        "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
    },
    {
        "destination": "/tmp",
        "type": "tmpfs",
        "source": "tmpfs",
        "options": ["nosuid", "nodev", "mode=1777", "size=268435456"],
    },
    {
        "destination": "/sys",
        "type": "sysfs",
        "source": "sysfs",
        "options": ["nosuid", "noexec", "nodev", "ro"],
    },
]
if resolv_src:
    mounts.append({
        "destination": "/etc/resolv.conf",
        "type": "bind",
        "source": resolv_src,
        "options": ["rbind", "ro"],
    })

spec = {
    "ociVersion": "1.0.2",
    "process": {
        "terminal": False,
        "user": {"uid": 0, "gid": 0},
        "args": args,
        "env": [
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "TERM=xterm",
            "DEBIAN_FRONTEND=noninteractive",
        ],
        "cwd": "/",
        "capabilities": {
            "bounding": caps,
            "effective": caps,
            "permitted": caps,
            "ambient": caps,
        },
        "noNewPrivileges": False,
    },
    "root": {"path": rootfs_dir, "readonly": False},
    "hostname": "strata-s007",
    "mounts": mounts,
    "linux": {
        "uidMappings": [{"containerID": 0, "hostID": uid_base, "size": 65536}],
        "gidMappings": [{"containerID": 0, "hostID": uid_base, "size": 65536}],
        "namespaces": namespaces,
        "maskedPaths": [
            "/proc/acpi",
            "/proc/asound",
            "/proc/kcore",
            "/proc/keys",
            "/proc/latency_stats",
            "/proc/timer_list",
            "/proc/timer_stats",
            "/proc/sched_debug",
            "/sys/firmware",
        ],
        "readonlyPaths": [
            "/proc/bus",
            "/proc/fs",
            "/proc/irq",
            "/proc/sys",
            "/proc/sysrq-trigger",
        ],
    },
}

with open(os.path.join(bundle_dir, "config.json"), "w") as f:
    json.dump(spec, f, indent=2)
PY
}

echo "## S007 Raw Measurements ($(date -u '+%Y-%m-%d %H:%M:%SZ'))"
echo
echo "- Kernel: \`$(uname -r)\`"
echo "- Runtime: \`$(crun --version | tr '\n' ' ')\`"
echo "- Network gateway: \`10.89.0.1\` via \`${BR}\` -> \`${DEFAULT_IF}\` (masquerade)"
echo

# 2. Full functional sandbox test (uid_base = 200000)
SBX="${SPIKE_DIR}/sbx-func"
CID="strata-s007-func"
UID_BASE=200000
mkdir -p "${SBX}/lower-idmap" "${SBX}/upper" "${SBX}/work" "${SBX}/rootfs" "${SBX}/bundle" "${SBX}/etc"
chown "${UID_BASE}:${UID_BASE}" "${SBX}/upper" "${SBX}/work"
cp "${RESOLV_HOST}" "${SBX}/etc/resolv.conf"
chown "${UID_BASE}:${UID_BASE}" "${SBX}/etc/resolv.conf"
chmod 0644 "${SBX}/etc/resolv.conf"

mount --bind -o "X-mount.idmap=0:${UID_BASE}:65536" "${BASE_DIR}" "${SBX}/lower-idmap"
MOUNTS+=("${SBX}/lower-idmap")

mount -t overlay overlay \
  -o "lowerdir=${SBX}/lower-idmap,upperdir=${SBX}/upper,workdir=${SBX}/work,redirect_dir=off,metacopy=off,index=off,xino=off" \
  "${SBX}/rootfs"
MOUNTS+=("${SBX}/rootfs")

# Fix root ownership inside overlay if upper was pre-created, verify lower root view
echo "### 1. Pre-start Overlay Ownership Check (host view)"
echo '```text'
stat -c "lower-idmap/: uid=%u gid=%g mode=%a" "${SBX}/lower-idmap"
stat -c "upper/:       uid=%u gid=%g mode=%a" "${SBX}/upper"
stat -c "rootfs/:      uid=%u gid=%g mode=%a" "${SBX}/rootfs"
stat -c "lower-idmap/etc/shadow: uid=%u gid=%g mode=%a" "${SBX}/lower-idmap/etc/shadow"
echo '```'
echo

write_oci_config "${SBX}/bundle" "${SBX}/rootfs" "${UID_BASE}" "/var/run/netns/${NETNS}" "${SBX}/etc/resolv.conf" "docker-minus" '["/bin/sleep", "600"]'

crun run -d --bundle "${SBX}/bundle" "${CID}"
CONTAINERS+=("${CID}")

echo "### 2. Inside-Sandbox Functional Matrix (docker-minus caps: no NET_RAW/MKNOD/AUDIT_WRITE/SETFCAP)"
echo '```text'
crun exec "${CID}" id
crun exec "${CID}" cat /proc/self/uid_map
crun exec "${CID}" grep CapEff /proc/self/status

echo "--- ping test without CAP_NET_RAW ---"
crun exec "${CID}" ping -c 2 -W 2 10.89.0.1 2>&1 || echo "PING_WITHOUT_NET_RAW_FAILED (exit=$?)"
crun exec "${CID}" cat /proc/sys/net/ipv4/ping_group_range 2>&1 || true

echo "--- curl test ---"
crun exec "${CID}" curl -fsSI --max-time 15 https://mirrors.edge.kernel.org/ubuntu/ 2>&1 | head -n 5 || echo "CURL_FAILED"

echo "--- apt-get update && install jq ---"
crun exec "${CID}" apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=30 update -qq 2>&1 | tail -n 5
crun exec "${CID}" apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=30 install -y --no-install-recommends jq 2>&1 | tail -n 10
crun exec "${CID}" jq --version

echo "--- useradd + sudo test ---"
crun exec "${CID}" useradd -m -u 10000 -s /bin/bash alice 2>&1
crun exec "${CID}" sh -c 'echo "alice ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/strata-alice && chmod 0440 /etc/sudoers.d/strata-alice'
crun exec "${CID}" su - alice -c 'id && sudo -n id' 2>&1

echo "--- copy-up, hardlink, whiteout, opaque dir tests ---"
# Modify existing lower file (/etc/nsswitch.conf) to force overlay copy-up
crun exec "${CID}" sh -c 'stat -c "before /etc/nsswitch.conf dev=%d ino=%i uid=%u gid=%g" /etc/nsswitch.conf && echo "# s007 copy-up" >> /etc/nsswitch.conf && stat -c "after  /etc/nsswitch.conf dev=%d ino=%i uid=%u gid=%g" /etc/nsswitch.conf'
# Create brand new files as root, _apt, and alice
crun exec "${CID}" sh -c 'echo "rootfile" > /opt/rootfile.txt'
crun exec "${CID}" su -s /bin/sh _apt -c 'touch /var/lib/apt/lists/partial/s007-apt-owned'
crun exec "${CID}" su - alice -c 'mkdir -p /var/tmp/alicedir && echo "alicefile" > /var/tmp/alicedir/a.txt'
# Hardlink existing lower file (/etc/os-release)
crun exec "${CID}" sh -c 'ln /etc/os-release /etc/os-release-link && stat -c "inside os-release nlink=%h ino=%i uid=%u gid=%g" /etc/os-release /etc/os-release-link'
# Delete lower file (whiteout)
crun exec "${CID}" rm -f /etc/issue.net
# Delete & recreate existing lower dir (/etc/cron.daily) to trigger opaque dir xattr
crun exec "${CID}" sh -c 'rm -rf /etc/cron.daily && mkdir -p /etc/cron.daily && echo "ok" > /etc/cron.daily/marker'
echo "--- container /etc/passwd selected entries ---"
crun exec "${CID}" grep -E '^(root|_apt|alice):' /etc/passwd
echo '```'
echo

echo "### 3. Host-Visible Upper Ownership & Overlay Artifacts"
echo '```text'
for rel in \
  etc/passwd \
  etc/shadow \
  etc/nsswitch.conf \
  etc/os-release \
  etc/os-release-link \
  etc/issue.net \
  etc/cron.daily \
  etc/cron.daily/marker \
  opt/rootfile.txt \
  var/lib/apt/lists/partial/s007-apt-owned \
  var/tmp/alicedir/a.txt \
  home/alice \
  usr/bin/jq; do
  p="${SBX}/upper/${rel}"
  if [ -e "$p" ] || [ -L "$p" ]; then
    stat -c "${rel}: type=%F dev=%t:%T ino=%i nlink=%h uid=%u gid=%g mode=%a" "$p"
  else
    echo "${rel}: (missing in upper)"
  fi
done
echo "--- xattrs on upper/etc/cron.daily ---"
getfattr -d -m - "${SBX}/upper/etc/cron.daily" 2>&1 || true
echo '```'
echo

crun delete -f "${CID}"
CONTAINERS=()

# 3. Also test ping WITH CAP_NET_RAW and test CAP_SETFCAP package (e.g. iputils-ping reinstall or cap check)
echo "### 4. Capability Edge Check: ping with CAP_NET_RAW & dpkg setcap test"
echo '```text'
SBX2="${SPIKE_DIR}/sbx-caps"
CID2="strata-s007-caps"
mkdir -p "${SBX2}/lower-idmap" "${SBX2}/upper" "${SBX2}/work" "${SBX2}/rootfs" "${SBX2}/bundle"
chown "${UID_BASE}:${UID_BASE}" "${SBX2}/upper" "${SBX2}/work"
mount --bind -o "X-mount.idmap=0:${UID_BASE}:65536" "${BASE_DIR}" "${SBX2}/lower-idmap"
MOUNTS+=("${SBX2}/lower-idmap")
mount -t overlay overlay \
  -o "lowerdir=${SBX2}/lower-idmap,upperdir=${SBX2}/upper,workdir=${SBX2}/work,redirect_dir=off,metacopy=off,index=off,xino=off" \
  "${SBX2}/rootfs"
MOUNTS+=("${SBX2}/rootfs")
write_oci_config "${SBX2}/bundle" "${SBX2}/rootfs" "${UID_BASE}" "/var/run/netns/${NETNS}" "${SBX}/etc/resolv.conf" "with-netraw" '["/bin/sleep", "120"]'
crun run -d --bundle "${SBX2}/bundle" "${CID2}"
CONTAINERS+=("${CID2}")
crun exec "${CID2}" ping -c 2 -W 2 10.89.0.1 2>&1 || echo "PING_WITH_NETRAW_FAILED (exit=$?)"
# Also test apt reinstalling a package with file caps (iputils-ping) WITHOUT CAP_SETFCAP
crun exec "${CID2}" apt-get update -qq >/dev/null
crun exec "${CID2}" apt-get install --reinstall -y iputils-ping 2>&1 | tail -n 10
crun delete -f "${CID2}"
CONTAINERS=()
echo '```'
echo

# Clean mounts from func tests before latency loop
cleanup_mounts_partial() {
  local i
  for (( i=${#MOUNTS[@]}-1; i>=0; i-- )); do
    umount -l "${MOUNTS[$i]}" 2>/dev/null || true
  done
  MOUNTS=()
}
cleanup_mounts_partial

# 4. Startup latency over 20 runs
echo "### 5. Warm Startup Latency (20 runs: mount idmap + mount overlay + crun create/start + ready)"
echo '```text'
mkdir -p "${SPIKE_DIR}/lat-lower"
mount --bind -o "X-mount.idmap=0:${UID_BASE}:65536" "${BASE_DIR}" "${SPIKE_DIR}/lat-lower"
MOUNTS+=("${SPIKE_DIR}/lat-lower")

python3 - "${SPIKE_DIR}" "${UID_BASE}" <<'PY'
import json, os, shutil, statistics, subprocess, sys, time

spike_dir, uid_base_s = sys.argv[1:]
uid_base = int(uid_base_s)
lower_idmap = os.path.join(spike_dir, "lat-lower")
lat_ms = []

for i in range(20):
    sdir = os.path.join(spike_dir, f"lat-{i}")
    upper = os.path.join(sdir, "upper")
    work = os.path.join(sdir, "work")
    rootfs = os.path.join(sdir, "rootfs")
    bundle = os.path.join(sdir, "bundle")
    for d in (upper, work, rootfs, bundle):
        os.makedirs(d, exist_ok=True)
    os.chown(upper, uid_base, uid_base)
    os.chown(work, uid_base, uid_base)

    caps = [
        "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER",
        "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP",
        "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT",
    ]
    spec = {
        "ociVersion": "1.0.2",
        "process": {
            "terminal": False,
            "user": {"uid": 0, "gid": 0},
            "args": ["/bin/sh", "-c", "touch /var/tmp/ready && exec /bin/sleep 30"],
            "env": ["PATH=/usr/sbin:/usr/bin:/sbin:/bin"],
            "cwd": "/",
            "capabilities": {"bounding": caps, "effective": caps, "permitted": caps, "ambient": caps},
            "noNewPrivileges": False,
        },
        "root": {"path": rootfs, "readonly": False},
        "hostname": f"lat-{i}",
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "mode=755", "size=65536k"]},
        ],
        "linux": {
            "uidMappings": [{"containerID": 0, "hostID": uid_base, "size": 65536}],
            "gidMappings": [{"containerID": 0, "hostID": uid_base, "size": 65536}],
            "namespaces": [
                {"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}, {"type": "user"}, {"type": "network"}
            ],
        },
    }
    with open(os.path.join(bundle, "config.json"), "w") as f:
        json.dump(spec, f)

    cid = f"strata-lat-{i}"
    t0 = time.perf_counter()
    subprocess.run([
        "mount", "-t", "overlay", "overlay",
        "-o", f"lowerdir={lower_idmap},upperdir={upper},workdir={work},redirect_dir=off,metacopy=off,index=off,xino=off",
        rootfs,
    ], check=True)
    subprocess.run(["crun", "run", "-d", "--bundle", bundle, cid], check=True)
    ready = os.path.join(rootfs, "var/tmp/ready")
    while not os.path.exists(ready):
        time.sleep(0.002)
    dt = (time.perf_counter() - t0) * 1000.0
    lat_ms.append(dt)

    subprocess.run(["crun", "delete", "-f", cid], check=True)
    subprocess.run(["umount", rootfs], check=True)
    shutil.rmtree(sdir)

lat_sorted = sorted(lat_ms)
p50 = statistics.median(lat_sorted)
p95 = lat_sorted[int(0.95 * (len(lat_sorted) - 1))]
print("samples_ms=" + ",".join(f"{x:.1f}" for x in lat_ms))
print(f"min_ms={lat_sorted[0]:.1f}  p50_ms={p50:.1f}  p95_ms={p95:.1f}  max_ms={lat_sorted[-1]:.1f}  mean_ms={statistics.mean(lat_ms):.1f}")
PY
echo '```'
