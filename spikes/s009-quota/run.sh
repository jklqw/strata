#!/usr/bin/env bash
set -euo pipefail

# S009 Spike: XFS Project Quota Evaluation (separate project IDs for upper & home, ENOSPC, inodes, cost)
# Runs as root inside the dev VM on XFS /var/lib/strata.

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: S009 spike must run as root" >&2
  exit 1
fi

DATA_DIR="${STRATA_DATA_DIR:-/var/lib/strata}"
BASE_DIR="${DATA_DIR}/spike-base/ubuntu-24.04"
SPIKE_DIR="${DATA_DIR}/spike-s009"

PROJ_UPPER=30001
PROJ_HOME=30002
PROJ_BENCH=30003

CONTAINERS=()
MOUNTS=()

cleanup() {
  local c i
  for c in "${CONTAINERS[@]:-}"; do
    crun delete -f "$c" 2>/dev/null || true
  done
  for (( i=${#MOUNTS[@]}-1; i>=0; i-- )); do
    umount -l "${MOUNTS[$i]}" 2>/dev/null || true
  done
  # Reset quota limits for test project IDs
  for pid in "${PROJ_UPPER}" "${PROJ_HOME}" "${PROJ_BENCH}"; do
    xfs_quota -x -c "limit -p bsoft=0 bhard=0 isoft=0 ihard=0 ${pid}" "${DATA_DIR}" 2>/dev/null || true
  done
  rm -rf "${SPIKE_DIR}"
}
trap cleanup EXIT

if [ ! -f "${BASE_DIR}/etc/os-release" ]; then
  echo "ERROR: base layer ${BASE_DIR} missing (run S006 first)" >&2
  exit 1
fi

rm -rf "${SPIKE_DIR}"
mkdir -p "${SPIKE_DIR}"

echo "## S009 Raw Measurements ($(date -u '+%Y-%m-%d %H:%M:%SZ'))"
echo
echo "- Filesystem: \`$(findmnt -no SOURCE,FSTYPE,OPTIONS "${DATA_DIR}")\`"
echo

# Verify kernel + xfs_quota state
echo "### 1. XFS Quota State & Project ID Isolation Test"
echo '```text'
xfs_quota -x -c 'state' "${DATA_DIR}"

SBX="${SPIKE_DIR}/sbx"
UID_BASE=210000
mkdir -p "${SBX}/lower-idmap" "${SBX}/upper" "${SBX}/work" "${SBX}/home" "${SBX}/rootfs" "${SBX}/bundle"

# Set inheritable project IDs on upper+work (system diff) and home (separate ID!)
chattr -p "${PROJ_UPPER}" +P "${SBX}/upper" "${SBX}/work"
chattr -p "${PROJ_HOME}" +P "${SBX}/home"

# Enforce independent block + inode limits
# upper: 32 MiB block, 500 inodes; home: 16 MiB block, 100 inodes
xfs_quota -x -c "limit -p bsoft=32m bhard=32m isoft=500 ihard=500 ${PROJ_UPPER}" "${DATA_DIR}"
xfs_quota -x -c "limit -p bsoft=16m bhard=16m isoft=100 ihard=100 ${PROJ_HOME}" "${DATA_DIR}"

lsattr -pd "${SBX}/upper" "${SBX}/work" "${SBX}/home"
xfs_quota -x -c 'report -p -b -i -n' "${DATA_DIR}"
echo '```'
echo

# 2. Test inside a real crun+userns sandbox with overlay + separate home bind mount
chown "${UID_BASE}:${UID_BASE}" "${SBX}/upper" "${SBX}/work"
# Home belongs to sandbox user uid 10000 (mapped -> 220000)
chown "$((UID_BASE + 10000)):$((UID_BASE + 10000))" "${SBX}/home"

mount --bind -o "X-mount.idmap=0:${UID_BASE}:65536" "${BASE_DIR}" "${SBX}/lower-idmap"
MOUNTS+=("${SBX}/lower-idmap")
mount -t overlay overlay \
  -o "lowerdir=${SBX}/lower-idmap,upperdir=${SBX}/upper,workdir=${SBX}/work,redirect_dir=off,metacopy=off,index=off,xino=off" \
  "${SBX}/rootfs"
MOUNTS+=("${SBX}/rootfs")

mkdir -p "${SBX}/rootfs/home/alice"
chown "$((UID_BASE + 10000)):$((UID_BASE + 10000))" "${SBX}/rootfs/home/alice"

python3 - "${SBX}/bundle/config.json" "${SBX}/rootfs" "${SBX}/home" "${UID_BASE}" <<'PY'
import json, sys

out, rootfs, home_dir, uid_base_s = sys.argv[1:]
uid_base = int(uid_base_s)
caps = [
    "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FSETID", "CAP_FOWNER",
    "CAP_KILL", "CAP_SETGID", "CAP_SETUID", "CAP_SETPCAP",
]
spec = {
    "ociVersion": "1.0.2",
    "process": {
        "terminal": False,
        "user": {"uid": 0, "gid": 0},
        "args": ["/bin/sleep", "300"],
        "env": ["PATH=/usr/sbin:/usr/bin:/sbin:/bin"],
        "cwd": "/",
        "capabilities": {"bounding": caps, "effective": caps, "permitted": caps, "ambient": caps},
        "noNewPrivileges": False,
    },
    "root": {"path": rootfs, "readonly": False},
    "hostname": "strata-s009",
    "mounts": [
        {"destination": "/proc", "type": "proc", "source": "proc"},
        {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "mode=755", "size=65536k"]},
        {"destination": "/home/alice", "type": "bind", "source": home_dir, "options": ["rbind", "rw"]},
    ],
    "linux": {
        "uidMappings": [{"containerID": 0, "hostID": uid_base, "size": 65536}],
        "gidMappings": [{"containerID": 0, "hostID": uid_base, "size": 65536}],
        "namespaces": [
            {"type": "pid"}, {"type": "ipc"}, {"type": "uts"}, {"type": "mount"}, {"type": "user"}, {"type": "network"}
        ],
    },
}
with open(out, "w") as f:
    json.dump(spec, f, indent=2)
PY

CID="strata-s009-sbx"
crun run -d --bundle "${SBX}/bundle" "${CID}"
CONTAINERS+=("${CID}")

echo "### 2. Inside-Sandbox ENOSPC & Separate Accounting Tests"
echo '```text'
echo "--- Block limit on upper (/var/tmp, 32 MiB limit) ---"
crun exec "${CID}" sh -c 'dd if=/dev/zero of=/var/tmp/fill.bin bs=1M count=64 2>&1 || echo "UPPER_WRITE_EXIT=$?"'
ls -lh "${SBX}/rootfs/var/tmp/fill.bin"

echo "--- Verify home (/home/alice, 16 MiB limit) still writable while upper is full ---"
crun exec "${CID}" sh -c 'dd if=/dev/zero of=/home/alice/ok.bin bs=1M count=8 2>&1 && ls -lh /home/alice/ok.bin'

echo "--- Verify df inside sandbox vs host quota report ---"
crun exec "${CID}" df -h / /home/alice
xfs_quota -x -c 'report -p -b -i -n' "${DATA_DIR}" | grep -E "Project ID|${PROJ_UPPER}|${PROJ_HOME}" || true

echo "--- Free upper space, then trigger block ENOSPC on home ---"
crun exec "${CID}" rm -f /var/tmp/fill.bin
crun exec "${CID}" sh -c 'dd if=/dev/zero of=/home/alice/fill_home.bin bs=1M count=32 2>&1 || echo "HOME_WRITE_EXIT=$?"'
crun exec "${CID}" rm -f /home/alice/ok.bin /home/alice/fill_home.bin

echo "--- Inode limit test on home (ihard=100) ---"
crun exec "${CID}" python3 - <<'PY'
import os, errno
created = 0
err = None
for i in range(150):
    try:
        with open(f"/home/alice/f_{i}", "w") as f:
            f.write("x")
        created += 1
    except OSError as e:
        err = f"errno={e.errno} ({errno.errorcode.get(e.errno)}): {e.strerror}"
        break
print(f"created_files={created}, hit_limit={err}")
PY
xfs_quota -x -c 'report -p -b -i -n' "${DATA_DIR}" | grep -E "Project ID|${PROJ_UPPER}|${PROJ_HOME}" || true

echo "--- Test mismatched project ID EXDEV behavior between work and upper ---"
# Create a lower file copy-up / rename check inside overlay when work matches vs mismatch
mkdir -p "${SPIKE_DIR}/exdev-lower" "${SPIKE_DIR}/exdev-upper" "${SPIKE_DIR}/exdev-work" "${SPIKE_DIR}/exdev-merged"
echo "hi" > "${SPIKE_DIR}/exdev-lower/test.txt"
chattr -p "${PROJ_UPPER}" +P "${SPIKE_DIR}/exdev-upper"
chattr -p "${PROJ_HOME}" +P "${SPIKE_DIR}/exdev-work"
mount -t overlay overlay \
  -o "lowerdir=${SPIKE_DIR}/exdev-lower,upperdir=${SPIKE_DIR}/exdev-upper,workdir=${SPIKE_DIR}/exdev-work,redirect_dir=off,metacopy=off,index=off,xino=off" \
  "${SPIKE_DIR}/exdev-merged" 2>&1 || echo "EXDEV_MOUNT_ERR=$?"
if mountpoint -q "${SPIKE_DIR}/exdev-merged"; then
  MOUNTS+=("${SPIKE_DIR}/exdev-merged")
  echo "modified" >> "${SPIKE_DIR}/exdev-merged/test.txt" 2>&1 || echo "EXDEV_COPYUP_ERR=$?"
  touch "${SPIKE_DIR}/exdev-merged/newfile" 2>&1 || echo "EXDEV_CREATE_ERR=$?"
  umount "${SPIKE_DIR}/exdev-merged" || true
  unset 'MOUNTS[-1]'
fi
echo '```'
echo

crun delete -f "${CID}"
CONTAINERS=()

echo "### 3. Enforcement & Accounting Cost (2,000 files create+unlink + usage query)"
echo '```text'
mkdir -p "${SPIKE_DIR}/bench-noquota" "${SPIKE_DIR}/bench-quota"
chattr -p "${PROJ_BENCH}" +P "${SPIKE_DIR}/bench-quota"
xfs_quota -x -c "limit -p bsoft=512m bhard=512m isoft=10000 ihard=10000 ${PROJ_BENCH}" "${DATA_DIR}"

python3 - "${SPIKE_DIR}/bench-noquota" "${SPIKE_DIR}/bench-quota" "${DATA_DIR}" <<'PY'
import os, subprocess, sys, time

d_no, d_q, data_dir = sys.argv[1:]

def bench_writes(path):
    t0 = time.perf_counter()
    for i in range(2000):
        with open(os.path.join(path, f"file_{i}"), "wb") as f:
            f.write(b"a" * 4096)
    os.sync()
    return (time.perf_counter() - t0) * 1000.0

t_no = bench_writes(d_no)
t_q = bench_writes(d_q)
print(f"write_2000x4K_noquota_ms={t_no:.1f}")
print(f"write_2000x4K_prjquota_ms={t_q:.1f}")
print(f"overhead_pct={((t_q - t_no) / t_no) * 100.0:.2f}%")

t0 = time.perf_counter()
subprocess.run(["xfs_quota", "-x", "-c", "report -p -b -i -n", data_dir], check=True, stdout=subprocess.DEVNULL)
t_xfs_q = (time.perf_counter() - t0) * 1000.0

t0 = time.perf_counter()
subprocess.run(["du", "-sb", d_q], check=True, stdout=subprocess.DEVNULL)
t_du = (time.perf_counter() - t0) * 1000.0

print(f"query_xfs_quota_ms={t_xfs_q:.2f}")
print(f"query_du_2000files_ms={t_du:.2f}")
PY
echo '```'
