#!/usr/bin/env bash
set -euo pipefail

# S008 Spike: Runtime B prototype (gVisor runsc over host overlay rootfs) + perf & page-cache comparison vs crun.
# Runs as root inside the dev VM on XFS /var/lib/strata.

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: S008 spike must run as root" >&2
  exit 1
fi

DATA_DIR="${STRATA_DATA_DIR:-/var/lib/strata}"
BASE_DIR="${DATA_DIR}/spike-base/ubuntu-24.04"
SPIKE_DIR="${DATA_DIR}/spike-s008"
NETNS="strata-s008-ns"
BR="strata-s008br"
VETH_H="veth-s008-h"
VETH_C="veth-s008-c"
NFT_TABLE="strata_s008"
RUNSC_ROOT="/run/runsc-s008"
CONTAINERS=()
CRUN_CONTAINERS=()
MOUNTS=()
PIDS=()
PREV_IP_FWD=""

cleanup() {
  local c i
  for c in "${CONTAINERS[@]:-}"; do
    runsc --root="${RUNSC_ROOT}" delete -force "$c" 2>/dev/null || true
  done
  for c in "${CRUN_CONTAINERS[@]:-}"; do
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
  umount -l "${RUNSC_ROOT}/null-netns" 2>/dev/null || true
  rm -rf "${SPIKE_DIR}" "${RUNSC_ROOT}"
}
trap cleanup EXIT

if [ ! -f "${BASE_DIR}/etc/os-release" ]; then
  echo "ERROR: base layer ${BASE_DIR} missing (run S006 first)" >&2
  exit 1
fi

umount -l "${RUNSC_ROOT}/null-netns" 2>/dev/null || true
rm -rf "${SPIKE_DIR}" "${RUNSC_ROOT}"
mkdir -p "${SPIKE_DIR}" "${RUNSC_ROOT}"

# Network setup for runsc sandbox testing
PREV_IP_FWD="$(sysctl -n net.ipv4.ip_forward)"
sysctl -qw net.ipv4.ip_forward=1
DEFAULT_IF="$(ip route show default | awk '/default/ {print $5; exit}')"

ip link add "${BR}" type bridge
ip addr add 10.90.0.1/24 dev "${BR}"
ip link set "${BR}" up

ip netns add "${NETNS}"
ip link add "${VETH_H}" type veth peer name "${VETH_C}"
ip link set "${VETH_H}" master "${BR}"
ip link set "${VETH_H}" up
ip link set "${VETH_C}" netns "${NETNS}"
ip -n "${NETNS}" link set lo up
ip -n "${NETNS}" link set "${VETH_C}" up
ip -n "${NETNS}" addr add 10.90.0.2/24 dev "${VETH_C}"
ip -n "${NETNS}" route add default via 10.90.0.1

nft add table ip "${NFT_TABLE}"
nft add chain ip "${NFT_TABLE}" postrouting '{ type nat hook postrouting priority srcnat ; policy accept ; }'
nft add rule ip "${NFT_TABLE}" postrouting ip saddr 10.90.0.0/24 oifname "${DEFAULT_IF}" masquerade

RESOLV_HOST="/run/systemd/resolve/resolv.conf"
if [ ! -s "${RESOLV_HOST}" ]; then
  RESOLV_HOST="/etc/resolv.conf"
fi

write_runsc_config() {
  local bundle_dir="$1"
  local rootfs_dir="$2"
  local netns_path="$3"
  local resolv_src="$4"
  local cmd_json="$5"

  python3 - "$bundle_dir" "$rootfs_dir" "$netns_path" "$resolv_src" "$cmd_json" <<'PY'
import json, os, sys

bundle_dir, rootfs_dir, netns_path, resolv_src, cmd_json = sys.argv[1:]
args = json.loads(cmd_json)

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

namespaces = [
    {"type": "pid"},
    {"type": "ipc"},
    {"type": "uts"},
    {"type": "mount"},
]
if netns_path:
    namespaces.append({"type": "network", "path": netns_path})
else:
    namespaces.append({"type": "network"})

mounts = [
    {"destination": "/proc", "type": "proc", "source": "proc"},
    {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
    {"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"]},
    {"destination": "/dev/shm", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]},
    {"destination": "/tmp", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "nodev", "mode=1777", "size=268435456"]},
    {"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"]},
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
    "hostname": "strata-s008",
    "mounts": mounts,
    "linux": {
        "namespaces": namespaces,
    },
}
with open(os.path.join(bundle_dir, "config.json"), "w") as f:
    json.dump(spec, f, indent=2)
PY
}

echo "## S008 Raw Measurements ($(date -u '+%Y-%m-%d %H:%M:%SZ'))"
echo
echo "- Kernel: \`$(uname -r)\`"
echo "- Runtime: \`$(runsc --version | tr '\n' ' ')\`"
echo "- Platform: \`systrap\` (default); network: \`--network=sandbox\`; rootfs overlay mode: \`--overlay2=none\`"
echo

# 1. Functional Compatibility Matrix under runsc + host overlay rootfs
SBX="${SPIKE_DIR}/sbx-func"
CID="strata-s008-func"
mkdir -p "${SBX}/upper" "${SBX}/work" "${SBX}/rootfs" "${SBX}/bundle" "${SBX}/etc"
cp "${RESOLV_HOST}" "${SBX}/etc/resolv.conf"
chmod 0644 "${SBX}/etc/resolv.conf"

mount -t overlay overlay \
  -o "lowerdir=${BASE_DIR},upperdir=${SBX}/upper,workdir=${SBX}/work,redirect_dir=off,metacopy=off,index=off,xino=off" \
  "${SBX}/rootfs"
MOUNTS+=("${SBX}/rootfs")

write_runsc_config "${SBX}/bundle" "${SBX}/rootfs" "/var/run/netns/${NETNS}" "${SBX}/etc/resolv.conf" '["/bin/sleep", "900"]'

runsc --root="${RUNSC_ROOT}" --network=sandbox --overlay2=none run --detach --bundle "${SBX}/bundle" "${CID}"
CONTAINERS+=("${CID}")

echo "### 1. Inside-Sandbox Functional Matrix (runsc over host overlay)"
echo '```text'
runsc --root="${RUNSC_ROOT}" exec "${CID}" id

echo "--- ping test ---"
runsc --root="${RUNSC_ROOT}" exec "${CID}" ping -c 2 -W 2 10.90.0.1 2>&1 || echo "RUNSC_PING_EXIT=$?"

echo "--- curl test ---"
runsc --root="${RUNSC_ROOT}" exec "${CID}" curl -fsSI --max-time 15 https://mirrors.edge.kernel.org/ubuntu/ 2>&1 | head -n 5 || echo "RUNSC_CURL_EXIT=$?"

echo "--- apt-get update && install jq fio sysbench ---"
runsc --root="${RUNSC_ROOT}" exec "${CID}" apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=30 update -qq 2>&1 | tail -n 5 || echo "APT_UPDATE_EXIT=$?"
runsc --root="${RUNSC_ROOT}" exec "${CID}" apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=30 install -y --no-install-recommends jq fio sysbench 2>&1 | tail -n 12 || echo "APT_INSTALL_EXIT=$?"
runsc --root="${RUNSC_ROOT}" exec "${CID}" jq --version 2>&1 || true

echo "--- useradd + sudo test ---"
runsc --root="${RUNSC_ROOT}" exec "${CID}" useradd -m -u 10000 -s /bin/bash alice 2>&1 || echo "USERADD_EXIT=$?"
runsc --root="${RUNSC_ROOT}" exec "${CID}" sh -c 'echo "alice ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/strata-alice && chmod 0440 /etc/sudoers.d/strata-alice'
runsc --root="${RUNSC_ROOT}" exec "${CID}" su - alice -c 'id && sudo -n id' 2>&1 || echo "SUDO_EXIT=$?"

echo "--- copy-up, hardlink, whiteout, opaque dir tests ---"
runsc --root="${RUNSC_ROOT}" exec "${CID}" sh -c 'echo "# s008 copy-up" >> /etc/nsswitch.conf && stat -c "inside /etc/nsswitch.conf uid=%u gid=%g" /etc/nsswitch.conf'
runsc --root="${RUNSC_ROOT}" exec "${CID}" sh -c 'echo "rootfile" > /opt/rootfile.txt'
runsc --root="${RUNSC_ROOT}" exec "${CID}" su - alice -c 'mkdir -p /var/tmp/alicedir && echo "alicefile" > /var/tmp/alicedir/a.txt'
runsc --root="${RUNSC_ROOT}" exec "${CID}" sh -c 'ln /etc/os-release /etc/os-release-link && stat -c "inside os-release nlink=%h ino=%i uid=%u gid=%g" /etc/os-release /etc/os-release-link' || echo "HARDLINK_EXIT=$?"
runsc --root="${RUNSC_ROOT}" exec "${CID}" rm -f /etc/issue.net || true
runsc --root="${RUNSC_ROOT}" exec "${CID}" sh -c 'rm -rf /etc/cron.daily && mkdir -p /etc/cron.daily && echo "ok" > /etc/cron.daily/marker' || true
echo '```'
echo

echo "### 2. Host-Visible Upper Ownership & Overlay Artifacts (after runsc)"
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
  var/tmp/alicedir/a.txt \
  home/alice; do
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

echo "### 3. Quick Performance Comparison: runsc (over same rootfs w/ fio+sysbench) vs crun"
echo '```text'
echo "--- sysbench cpu (runsc) ---"
runsc --root="${RUNSC_ROOT}" exec "${CID}" sysbench cpu --threads=1 --cpu-max-prime=20000 run | grep -E "events per second|total time:"
echo "--- fio 4K seq write + fsync & randread 64MiB (runsc) ---"
runsc --root="${RUNSC_ROOT}" exec "${CID}" fio --name=seqwrite --directory=/var/tmp --rw=write --bs=4k --size=64m --end_fsync=1 --group_reporting | grep -E "WRITE:|bw=|iops=" | head -n 4
runsc --root="${RUNSC_ROOT}" exec "${CID}" fio --name=randread --directory=/var/tmp --rw=randread --bs=4k --size=64m --group_reporting | grep -E "READ:|bw=|iops=" | head -n 4
runsc --root="${RUNSC_ROOT}" exec "${CID}" rm -f /var/tmp/seqwrite.* /var/tmp/randread.*
echo "--- syscall latency microbenchmark: 50000 stat(/etc/os-release) calls (runsc) ---"
runsc --root="${RUNSC_ROOT}" exec "${CID}" python3 -c '
import os, time
t0 = time.perf_counter()
for _ in range(50000):
    os.stat("/etc/os-release")
dt = time.perf_counter() - t0
print(f"50000_stat_s={dt:.3f}  us_per_stat={dt*1e6/50000:.2f}")
'

# Compare against crun using a fresh overlay whose lower includes sbx-func upper (so identical fio+sysbench binaries)
runsc --root="${RUNSC_ROOT}" delete -force "${CID}"
CONTAINERS=()

CRUN_SBX="${SPIKE_DIR}/crun-bench"
CRUN_CID="strata-s008-crun-bench"
mkdir -p "${CRUN_SBX}/lower-idmap" "${CRUN_SBX}/upper-func-idmap" "${CRUN_SBX}/upper" "${CRUN_SBX}/work" "${CRUN_SBX}/rootfs" "${CRUN_SBX}/bundle"
UID_BASE=220000
chown "${UID_BASE}:${UID_BASE}" "${CRUN_SBX}/upper" "${CRUN_SBX}/work"
mount --bind -o "X-mount.idmap=0:${UID_BASE}:65536" "${BASE_DIR}" "${CRUN_SBX}/lower-idmap"
MOUNTS+=("${CRUN_SBX}/lower-idmap")
mount --bind -o "X-mount.idmap=0:${UID_BASE}:65536" "${SBX}/upper" "${CRUN_SBX}/upper-func-idmap"
MOUNTS+=("${CRUN_SBX}/upper-func-idmap")
mount -t overlay overlay \
  -o "lowerdir=${CRUN_SBX}/upper-func-idmap:${CRUN_SBX}/lower-idmap,upperdir=${CRUN_SBX}/upper,workdir=${CRUN_SBX}/work,redirect_dir=off,metacopy=off,index=off,xino=off" \
  "${CRUN_SBX}/rootfs"
MOUNTS+=("${CRUN_SBX}/rootfs")

python3 - "${CRUN_SBX}/bundle/config.json" "${CRUN_SBX}/rootfs" "${UID_BASE}" <<'PY'
import json, sys
out, rootfs, uid_base_s = sys.argv[1:]
uid_base = int(uid_base_s)
caps = ["CAP_CHOWN","CAP_DAC_OVERRIDE","CAP_FSETID","CAP_FOWNER","CAP_KILL","CAP_SETGID","CAP_SETUID","CAP_SETPCAP"]
spec = {
  "ociVersion": "1.0.2",
  "process": {
    "terminal": False, "user": {"uid": 0, "gid": 0}, "args": ["/bin/sleep", "300"],
    "env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"], "cwd": "/",
    "capabilities": {"bounding": caps, "effective": caps, "permitted": caps, "ambient": caps},
    "noNewPrivileges": False,
  },
  "root": {"path": rootfs, "readonly": False},
  "hostname": "crun-bench",
  "mounts": [
    {"destination": "/proc", "type": "proc", "source": "proc"},
    {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "mode=755", "size=65536k"]},
  ],
  "linux": {
    "uidMappings": [{"containerID": 0, "hostID": uid_base, "size": 65536}],
    "gidMappings": [{"containerID": 0, "hostID": uid_base, "size": 65536}],
    "namespaces": [{"type": "pid"},{"type": "ipc"},{"type": "uts"},{"type": "mount"},{"type": "user"},{"type": "network"}],
  },
}
with open(out, "w") as f: json.dump(spec, f, indent=2)
PY
crun run -d --bundle "${CRUN_SBX}/bundle" "${CRUN_CID}"
CRUN_CONTAINERS+=("${CRUN_CID}")

echo "--- sysbench cpu (crun) ---"
crun exec "${CRUN_CID}" sysbench cpu --threads=1 --cpu-max-prime=20000 run | grep -E "events per second|total time:"
echo "--- fio 4K seq write + fsync & randread 64MiB (crun) ---"
crun exec "${CRUN_CID}" fio --name=seqwrite --directory=/var/tmp --rw=write --bs=4k --size=64m --end_fsync=1 --group_reporting | grep -E "WRITE:|bw=|iops=" | head -n 4
crun exec "${CRUN_CID}" fio --name=randread --directory=/var/tmp --rw=randread --bs=4k --size=64m --group_reporting | grep -E "READ:|bw=|iops=" | head -n 4
crun exec "${CRUN_CID}" rm -f /var/tmp/seqwrite.* /var/tmp/randread.*
echo "--- syscall latency microbenchmark: 50000 stat(/etc/os-release) calls (crun) ---"
crun exec "${CRUN_CID}" python3 -c '
import os, time
t0 = time.perf_counter()
for _ in range(50000):
    os.stat("/etc/os-release")
dt = time.perf_counter() - t0
print(f"50000_stat_s={dt:.3f}  us_per_stat={dt*1e6/50000:.2f}")
'
crun delete -f "${CRUN_CID}"
CRUN_CONTAINERS=()
echo '```'
echo

# 4. Page-cache sharing & memory footprint across N=1 and N=10 runsc sandboxes
echo "### 4. runsc Page-Cache Sharing & Memory Density (N = 0, 1, 10)"
sync
echo 3 > /proc/sys/vm/drop_caches
sleep 1

report_runsc_mem() {
  local n="$1"
  echo "#### Snapshot: runsc N=${n}"
  echo '```text'
  free -m
  grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|AnonPages|Mapped|Shmem):' /proc/meminfo
  if [ "$n" -gt 0 ]; then
    python3 - <<'PY'
import glob

keys = ["Rss", "Pss", "Shared_Clean", "Private_Dirty"]
totals = {k: 0 for k in keys}
count = 0
for cmdpath in glob.glob("/proc/[0-9]*/comm"):
    pid = cmdpath.split("/")[2]
    try:
        comm = open(cmdpath).read().strip()
        cmdline = open(f"/proc/{pid}/cmdline").read()
    except OSError:
        continue
    if "runsc" in comm or "runsc-s008" in cmdline:
        try:
            with open(f"/proc/{pid}/smaps_rollup") as f:
                count += 1
                for line in f:
                    for k in keys:
                        if line.startswith(k + ":"):
                            totals[k] += int(line.split()[1])
        except OSError:
            pass
print(f"runsc_host_procs={count}")
for k in keys:
    print(f"total_{k}_kB={totals[k]}")
PY
  fi
  echo '```'
  echo
}

report_runsc_mem 0
for target in 1 10; do
  cur="${#CONTAINERS[@]}"
  while [ "${cur}" -lt "${target}" ]; do
    cur=$((cur + 1))
    sdir="${SPIKE_DIR}/dens-${cur}"
    mkdir -p "${sdir}/upper" "${sdir}/work" "${sdir}/rootfs" "${sdir}/bundle"
    mount -t overlay overlay \
      -o "lowerdir=${BASE_DIR},upperdir=${sdir}/upper,workdir=${sdir}/work,redirect_dir=off,metacopy=off,index=off,xino=off" \
      "${sdir}/rootfs"
    MOUNTS+=("${sdir}/rootfs")
    cmd_py='["/usr/bin/python3","-c","import glob,hashlib,pathlib,time;h=hashlib.sha256();[h.update(pathlib.Path(p).read_bytes()) for p in (sorted(glob.glob(\"/usr/bin/*\"))[:80]+sorted(glob.glob(\"/usr/lib/x86_64-linux-gnu/*.so*\"))[:40]+sorted(glob.glob(\"/usr/lib/python3.12/*.py\"))[:80]) if pathlib.Path(p).is_file() and not pathlib.Path(p).is_symlink()];pathlib.Path(\"/var/tmp/ready\").write_text(h.hexdigest());time.sleep(300)"]'
    write_runsc_config "${sdir}/bundle" "${sdir}/rootfs" "" "" "${cmd_py}"
    dcid="strata-s008-d-${cur}"
    runsc --root="${RUNSC_ROOT}" --network=none --overlay2=none run --detach --bundle "${sdir}/bundle" "${dcid}"
    CONTAINERS+=("${dcid}")
    while [ ! -f "${sdir}/upper/var/tmp/ready" ]; do
      sleep 0.05
    done
  done
  sync
  sleep 0.5
  report_runsc_mem "${target}"
done

for c in "${CONTAINERS[@]}"; do
  runsc --root="${RUNSC_ROOT}" delete -force "$c" 2>/dev/null || true
done
CONTAINERS=()

# 5. Startup latency over 20 runs
echo "### 5. Warm Startup Latency (20 runs: mount overlay + runsc run --detach --overlay2=none + ready + delete)"
echo '```text'
python3 - "${SPIKE_DIR}" "${BASE_DIR}" "${RUNSC_ROOT}" <<'PY'
import json, os, shutil, statistics, subprocess, sys, time

spike_dir, base_dir, runsc_root = sys.argv[1:]
lat_ms = []

for i in range(20):
    sdir = os.path.join(spike_dir, f"lat-{i}")
    upper = os.path.join(sdir, "upper")
    work = os.path.join(sdir, "work")
    rootfs = os.path.join(sdir, "rootfs")
    bundle = os.path.join(sdir, "bundle")
    for d in (upper, work, rootfs, bundle):
        os.makedirs(d, exist_ok=True)
    spec = {
        "ociVersion": "1.0.2",
        "process": {
            "terminal": False, "user": {"uid": 0, "gid": 0},
            "args": ["/bin/sh", "-c", "touch /var/tmp/ready && exec /bin/sleep 30"],
            "env": ["PATH=/usr/sbin:/usr/bin:/sbin:/bin"], "cwd": "/",
            "noNewPrivileges": False,
        },
        "root": {"path": rootfs, "readonly": False},
        "hostname": f"rlat-{i}",
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "mode=755", "size=65536k"]},
        ],
        "linux": {"namespaces": [{"type": "pid"},{"type": "ipc"},{"type": "uts"},{"type": "mount"},{"type": "network"}]},
    }
    with open(os.path.join(bundle, "config.json"), "w") as f:
        json.dump(spec, f)

    cid = f"strata-s008-lat-{i}"
    t0 = time.perf_counter()
    subprocess.run([
        "mount", "-t", "overlay", "overlay",
        "-o", f"lowerdir={base_dir},upperdir={upper},workdir={work},redirect_dir=off,metacopy=off,index=off,xino=off",
        rootfs,
    ], check=True)
    subprocess.run(["runsc", f"--root={runsc_root}", "--network=none", "--overlay2=none", "run", "--detach", "--bundle", bundle, cid], check=True)
    ready = os.path.join(upper, "var/tmp/ready")
    while not os.path.exists(ready):
        time.sleep(0.005)
    dt = (time.perf_counter() - t0) * 1000.0
    lat_ms.append(dt)

    subprocess.run(["runsc", f"--root={runsc_root}", "delete", "-force", cid], check=True)
    subprocess.run(["umount", rootfs], check=True)
    shutil.rmtree(sdir)

lat_sorted = sorted(lat_ms)
p50 = statistics.median(lat_sorted)
p95 = lat_sorted[int(0.95 * (len(lat_sorted) - 1))]
print("samples_ms=" + ",".join(f"{x:.1f}" for x in lat_ms))
print(f"min_ms={lat_sorted[0]:.1f}  p50_ms={p50:.1f}  p95_ms={p95:.1f}  max_ms={lat_sorted[-1]:.1f}  mean_ms={statistics.mean(lat_ms):.1f}")
PY
echo '```'
