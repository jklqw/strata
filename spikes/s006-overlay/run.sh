#!/usr/bin/env bash
set -euo pipefail

# S006 Spike: Shared-Lower OverlayFS Density vs Full-Copy Baseline
# Runs as root on XFS /var/lib/strata inside the dev VM.

if [ "$(id -u)" -ne 0 ]; then
  echo "ERROR: S006 spike must run as root" >&2
  exit 1
fi

DATA_DIR="${STRATA_DATA_DIR:-/var/lib/strata}"
BASE_DIR="${DATA_DIR}/spike-base/ubuntu-24.04"
SPIKE_DIR="${DATA_DIR}/spike-s006"

PIDS=()
MOUNTS=()

cleanup_processes() {
  local pid
  for pid in "${PIDS[@]:-}"; do
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  PIDS=()
}

cleanup_mounts() {
  local i
  for (( i=${#MOUNTS[@]}-1; i>=0; i-- )); do
    umount -l "${MOUNTS[$i]}" 2>/dev/null || true
  done
  MOUNTS=()
}

cleanup() {
  cleanup_processes
  cleanup_mounts
  rm -rf "${SPIKE_DIR}"
}
trap cleanup EXIT

ensure_base() {
  local mirror="${STRATA_UBUNTU_MIRROR:-http://mirrors.edge.kernel.org/ubuntu}"
  if [ ! -f "${BASE_DIR}/etc/os-release" ]; then
    echo "[s006] Building Ubuntu 24.04 base layer with mmdebstrap (${mirror})..."
    rm -rf "${BASE_DIR}"
    mkdir -p "$(dirname "${BASE_DIR}")"
    mmdebstrap --variant=minbase \
      --aptopt='Acquire::Retries "5";' \
      --aptopt='Acquire::http::Timeout "30";' \
      --components="main universe" \
      --include="apt,ca-certificates,curl,iproute2,iputils-ping,netbase,passwd,procps,python3,sudo" \
      noble "${BASE_DIR}" "${mirror}"
  fi
}

drop_caches() {
  sync
  echo 3 > /proc/sys/vm/drop_caches
  sleep 1
}

report_mem_and_disk() {
  local mode="$1"
  local n="$2"
  local work_root="$3"

  echo "#### Snapshot: mode=${mode} N=${n}"
  echo '```text'
  echo "--- free -m ---"
  free -m
  echo "--- /proc/meminfo (selected) ---"
  grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapCached|Active|Inactive|AnonPages|Mapped|Shmem|Slab|SReclaimable):' /proc/meminfo
  if [ "${#PIDS[@]}" -gt 0 ]; then
    echo "--- /proc/<pid>/smaps_rollup aggregate (N=${#PIDS[@]}) ---"
    python3 - "${PIDS[@]}" <<'PY'
import sys

pids = [int(p) for p in sys.argv[1:]]
keys = ["Rss", "Pss", "Shared_Clean", "Shared_Dirty", "Private_Clean", "Private_Dirty", "Swap"]
totals = {k: 0 for k in keys}
live = 0
inodes = set()

for pid in pids:
    path = f"/proc/{pid}/smaps_rollup"
    try:
        with open(path) as f:
            live += 1
            for line in f:
                for k in keys:
                    if line.startswith(k + ":"):
                        totals[k] += int(line.split()[1])
        with open(f"/proc/{pid}/maps") as f:
            for line in f:
                if "/usr/bin/python3" in line or "libc.so.6" in line or "libpython3" in line:
                    parts = line.split()
                    if len(parts) >= 6:
                        inodes.add((parts[3], parts[4], parts[5]))
    except FileNotFoundError:
        pass

print(f"live_pids={live}")
for k in keys:
    val = totals[k]
    avg = val / live if live else 0.0
    print(f"total_{k}_kB={val}  avg_per_sandbox_kB={avg:.1f}")
print(f"distinct_mapped_binary_identities={len(inodes)}")
for dev, ino, name in sorted(inodes)[:6]:
    print(f"  sample_map dev={dev} ino={ino} path={name}")
PY
  fi
  echo "--- disk usage (${work_root}) ---"
  du -sh "${BASE_DIR}"
  if [ -d "${work_root}" ]; then
    du -sh "${work_root}"
    du -sb "${work_root}"
  fi
  df -BM "${DATA_DIR}"
  echo '```'
  echo
}

spawn_sandbox_proc() {
  local rootfs="$1"
  local idx="$2"
  local ready_file="${rootfs}/var/tmp/s006-${idx}.ready"
  rm -f "${ready_file}"

  # Start a resident sandbox process touching shared libs & ~15 MiB of base files
  chroot "${rootfs}" /usr/bin/python3 -c '
import glob, hashlib, json, pathlib, sqlite3, ssl, time, urllib.request, zlib, sys

h = hashlib.sha256()
total_bytes = 0
candidates = (
    sorted(glob.glob("/usr/bin/*"))[:80]
    + sorted(glob.glob("/usr/lib/x86_64-linux-gnu/*.so*"))[:40]
    + sorted(glob.glob("/usr/lib/python3.12/*.py"))[:80]
)
for p in candidates:
    fp = pathlib.Path(p)
    try:
        if fp.is_file() and not fp.is_symlink():
            b = fp.read_bytes()
            total_bytes += len(b)
            h.update(b)
    except OSError:
        pass

pathlib.Path(sys.argv[1]).write_text(f"{total_bytes} {h.hexdigest()}\n")
time.sleep(300)
' "/var/tmp/s006-${idx}.ready" >/dev/null 2>&1 &
  local pid=$!
  PIDS+=("${pid}")

  local tries=0
  while [ ! -f "${ready_file}" ]; do
    if ! kill -0 "${pid}" 2>/dev/null; then
      echo "ERROR: sandbox ${idx} exited unexpectedly" >&2
      exit 1
    fi
    tries=$((tries + 1))
    if [ "${tries}" -gt 100 ]; then
      echo "ERROR: timeout waiting for sandbox ${idx}" >&2
      exit 1
    fi
    sleep 0.05
  done
}

run_shared_lower() {
  local root="${SPIKE_DIR}/shared"
  mkdir -p "${root}"
  echo "### Scenario A: Shared Lower OverlayFS (\`N = 0, 1, 10, 20\`)"
  echo
  drop_caches
  report_mem_and_disk "shared-lower" 0 "${root}"

  local cur=0
  local target
  for target in 1 10 20; do
    while [ "${cur}" -lt "${target}" ]; do
      cur=$((cur + 1))
      local sdir="${root}/sbx-${cur}"
      mkdir -p "${sdir}/upper" "${sdir}/work" "${sdir}/rootfs"
      mount -t overlay overlay \
        -o "lowerdir=${BASE_DIR},upperdir=${sdir}/upper,workdir=${sdir}/work,redirect_dir=off,metacopy=off,index=off,xino=off" \
        "${sdir}/rootfs"
      MOUNTS+=("${sdir}/rootfs")
      spawn_sandbox_proc "${sdir}/rootfs" "${cur}"
    done
    sync
    sleep 0.5
    report_mem_and_disk "shared-lower" "${target}" "${root}"
  done

  cleanup_processes
  cleanup_mounts
  rm -rf "${root}"
}

run_full_copy() {
  local root="${SPIKE_DIR}/fullcopy"
  mkdir -p "${root}"
  echo "### Scenario B: Independent Full-Copy Baseline (\`N = 0, 1, 10, 20\`)"
  echo
  drop_caches
  report_mem_and_disk "full-copy" 0 "${root}"

  local cur=0
  local target
  for target in 1 10 20; do
    while [ "${cur}" -lt "${target}" ]; do
      cur=$((cur + 1))
      local sdir="${root}/sbx-${cur}"
      mkdir -p "${sdir}"
      # --reflink=never ensures distinct XFS extents and distinct inodes (true non-shared copy)
      cp -a --reflink=never "${BASE_DIR}" "${sdir}/rootfs"
      spawn_sandbox_proc "${sdir}/rootfs" "${cur}"
    done
    sync
    sleep 0.5
    report_mem_and_disk "full-copy" "${target}" "${root}"
  done

  cleanup_processes
  rm -rf "${root}"
  fstrim -v "${DATA_DIR}" >/dev/null 2>&1 || true
}

ensure_base
rm -rf "${SPIKE_DIR}"
mkdir -p "${SPIKE_DIR}"

echo "## Raw Measurements ($(date -u '+%Y-%m-%d %H:%M:%SZ'))"
echo
echo "- Hostname: \`$(hostname)\`"
echo "- Kernel: \`$(uname -r)\`"
echo "- Base rootfs: \`${BASE_DIR}\` (built via \`mmdebstrap\`, \`$(find "${BASE_DIR}" | wc -l)\` entries, \`$(du -sh "${BASE_DIR}" | cut -f1)\`)"
echo "- Overlay options: \`redirect_dir=off,metacopy=off,index=off,xino=off\`"
echo

run_shared_lower
run_full_copy
