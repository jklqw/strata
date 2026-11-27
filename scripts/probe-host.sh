#!/usr/bin/env bash
set -euo pipefail

# Probe Linux host/VM capabilities required by Strata and emit a Markdown report.
# Usage: ./scripts/probe-host.sh [STRATA_DATA_DIR]

DATA_DIR="${1:-${STRATA_DATA_DIR:-/var/lib/strata}}"
TMP_DIR="$(mktemp -d /tmp/strata-probe.XXXXXX)"
MOUNT_POINTS=()

cleanup() {
  local i
  for (( i=${#MOUNT_POINTS[@]}-1; i>=0; i-- )); do
    umount -l "${MOUNT_POINTS[$i]}" 2>/dev/null || true
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

is_root() {
  [ "$(id -u)" -eq 0 ]
}

have() {
  command -v "$1" >/dev/null 2>&1
}

echo "## Host Probe: $(hostname) ($(date -u '+%Y-%m-%d %H:%M:%SZ'))"
echo
echo "- **Run as:** \`$(id)\`"
echo "- **Data dir probed:** \`${DATA_DIR}\`"
echo

echo "### 1. System & Kernel"
echo
echo '```text'
uname -a
if [ -f /etc/os-release ]; then
  grep -E '^(NAME|VERSION|PRETTY_NAME)=' /etc/os-release
fi
echo "CPUs: $(nproc)"
free -m
if [ -f /sys/kernel/security/lsm ]; then
  echo "LSMs: $(cat /sys/kernel/security/lsm)"
fi
if have systemctl; then
  systemctl --version | head -n 2
fi
echo '```'
echo

echo "### 2. OverlayFS"
echo
echo '```text'
echo "grep overlay /proc/filesystems:"
grep -E '\boverlay\b' /proc/filesystems || echo "overlay not listed in /proc/filesystems"
if [ -d /sys/module/overlay/parameters ]; then
  echo "overlay module parameters:"
  for p in /sys/module/overlay/parameters/*; do
    echo "  $(basename "$p")=$(cat "$p" 2>/dev/null || echo unreadable)"
  done
fi
if is_root; then
  ov_base="${TMP_DIR}/ov"
  mkdir -p "${ov_base}/lower" "${ov_base}/upper" "${ov_base}/work" "${ov_base}/merged"
  echo "hello" > "${ov_base}/lower/base.txt"
  if mount -t overlay overlay \
    -o "lowerdir=${ov_base}/lower,upperdir=${ov_base}/upper,workdir=${ov_base}/work,redirect_dir=off,metacopy=off,index=off,xino=off" \
    "${ov_base}/merged" 2>&1; then
    MOUNT_POINTS+=("${ov_base}/merged")
    echo "overlay mount (redirect_dir=off,metacopy=off,index=off,xino=off): OK"
    touch "${ov_base}/merged/upper.txt"
    rm -f "${ov_base}/merged/base.txt"
    ls -la "${ov_base}/upper"
    umount "${ov_base}/merged"
    unset 'MOUNT_POINTS[-1]'
  else
    echo "overlay mount with §9.2 options: FAILED"
  fi
else
  echo "overlay live mount probe: SKIPPED (requires root)"
fi
echo '```'
echo

echo "### 3. User Namespaces & SubIDs"
echo
echo '```text'
for k in \
  /proc/sys/user/max_user_namespaces \
  /proc/sys/kernel/unprivileged_userns_clone \
  /proc/sys/kernel/apparmor_restrict_unprivileged_userns; do
  if [ -r "$k" ]; then
    echo "$k = $(cat "$k")"
  fi
done
echo "/etc/subuid:"
cat /etc/subuid 2>/dev/null || echo "(missing)"
echo "/etc/subgid:"
cat /etc/subgid 2>/dev/null || echo "(missing)"
if have unshare; then
  echo -n "unshare --user --map-root-user id: "
  unshare --user --map-root-user id 2>&1 || true
fi
if is_root && have unshare; then
  echo -n "unprivileged nobody unshare --user --map-root-user: "
  su -s /bin/sh nobody -c 'unshare --user --map-root-user id' 2>&1 || true
  echo -n "root direct uid_map/gid_map (0..65535 -> 200000..265535): "
  python3 - <<'PY' 2>&1 || echo "direct uid_map probe: FAILED"
import os, subprocess, time
p = subprocess.Popen(["unshare", "--user", "sleep", "2"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
time.sleep(0.15)
with open(f"/proc/{p.pid}/setgroups", "w") as f:
    f.write("allow")
with open(f"/proc/{p.pid}/uid_map", "w") as f:
    f.write("0 200000 65536\n")
with open(f"/proc/{p.pid}/gid_map", "w") as f:
    f.write("0 200000 65536\n")
uid_map = open(f"/proc/{p.pid}/uid_map").read().strip()
p.terminate()
p.wait()
print(f"OK ({uid_map})")
PY
fi
echo '```'
echo

echo "### 4. Idmapped Mounts (Kernel >= 5.19 + OverlayFS Lower)"
echo
echo '```text'
mount --version
if is_root; then
  id_src="${TMP_DIR}/id_src"
  id_lower="${TMP_DIR}/id_lower"
  id_upper="${TMP_DIR}/id_upper"
  id_work="${TMP_DIR}/id_work"
  id_merged="${TMP_DIR}/id_merged"
  mkdir -p "$id_src" "$id_lower" "$id_upper" "$id_work" "$id_merged"
  echo "lower-file" > "${id_src}/f.txt"
  mount --bind "$id_src" "$id_lower"
  MOUNT_POINTS+=("$id_lower")
  if mount -o "remount,bind,X-mount.idmap=0:200000:65536" "$id_lower" 2>/dev/null || \
     mount --bind -o "X-mount.idmap=0:200000:65536" "$id_src" "$id_merged" 2>/dev/null; then
    if mountpoint -q "$id_merged"; then
      MOUNT_POINTS+=("$id_merged")
      stat -c "idmapped bind file uid=%u gid=%g" "${id_merged}/f.txt"
      umount "$id_merged"
      unset 'MOUNT_POINTS[-1]'
    else
      stat -c "idmapped bind file uid=%u gid=%g" "${id_lower}/f.txt"
    fi
    umount "$id_lower"
    unset 'MOUNT_POINTS[-1]'

    # Now test idmapped mount as overlayfs lowerdir
    mount --bind -o "X-mount.idmap=0:200000:65536" "$id_src" "$id_lower"
    MOUNT_POINTS+=("$id_lower")
    if mount -t overlay overlay \
      -o "lowerdir=${id_lower},upperdir=${id_upper},workdir=${id_work},redirect_dir=off,metacopy=off,index=off,xino=off" \
      "$id_merged" 2>&1; then
      MOUNT_POINTS+=("$id_merged")
      stat -c "overlay over idmapped lower uid=%u gid=%g" "${id_merged}/f.txt"
      echo "overlay over idmapped lowerdir: OK"
      umount "$id_merged"
      unset 'MOUNT_POINTS[-1]'
    else
      echo "overlay over idmapped lowerdir: FAILED"
    fi
    umount "$id_lower"
    unset 'MOUNT_POINTS[-1]'
  else
    echo "X-mount.idmap bind probe: FAILED"
    umount "$id_lower" || true
    unset 'MOUNT_POINTS[-1]'
  fi
else
  echo "idmapped mount probe: SKIPPED (requires root)"
fi
echo '```'
echo

echo "### 5. Cgroup v2 & Controllers"
echo
echo '```text'
echo "cgroup fstype: $(stat -fc %T /sys/fs/cgroup 2>/dev/null || echo unknown)"
echo "root controllers: $(cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null || echo missing)"
echo "root subtree_control: $(cat /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || echo missing)"
if is_root && [ "$(stat -fc %T /sys/fs/cgroup)" = "cgroup2fs" ]; then
  cg_dir="/sys/fs/cgroup/strata-probe.scope"
  mkdir -p "$cg_dir"
  for ctrl in memory cpu io pids cpuset; do
    echo "+${ctrl}" > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
  done
  echo "probe dir files:"
  ls "$cg_dir" | grep -E '^(memory\.(max|high|swap\.max|oom\.group|events)|cpu\.(max|max\.burst|weight)|pids\.max|io\.max|cgroup\.freeze)$' | sort
  rmdir "$cg_dir"
else
  echo "cgroup controller file probe: SKIPPED (requires root + cgroup2fs)"
fi
echo '```'
echo

echo "### 6. Filesystems, Disk Quota & Encryption-at-Rest"
echo
echo '```text'
df -hT / "$DATA_DIR" 2>/dev/null || df -hT /
echo "findmnt ${DATA_DIR}:"
findmnt -no TARGET,SOURCE,FSTYPE,OPTIONS "$DATA_DIR" 2>/dev/null || echo "(${DATA_DIR} not a separate mountpoint)"
if have xfs_quota; then
  xfs_quota -V
  if is_root && [ -d "$DATA_DIR" ] && [ "$(stat -fc %T "$DATA_DIR")" = "xfs" ]; then
    xfs_quota -x -c 'state' "$DATA_DIR"
  fi
else
  echo "xfs_quota: not installed"
fi
for tool in quota repquota tune2fs cryptsetup fscrypt dmsetup; do
  if have "$tool"; then
    echo "$tool: $(command -v "$tool")"
  else
    echo "$tool: missing"
  fi
done
echo '```'
echo

echo "### 7. Networking, nftables & Traffic Control"
echo
echo '```text'
if have nft; then nft --version; else echo "nft: missing"; fi
if have ip; then ip -V; else echo "ip: missing"; fi
if have tc; then tc -V; else echo "tc: missing"; fi
if [ -r /proc/sys/net/ipv4/ip_forward ]; then
  echo "net.ipv4.ip_forward = $(cat /proc/sys/net/ipv4/ip_forward)"
fi
if is_root && have nft; then
  if nft add table inet strata_probe && nft delete table inet strata_probe; then
    echo "nftables table create/delete: OK"
  else
    echo "nftables table create/delete: FAILED"
  fi
else
  echo "nftables live probe: SKIPPED (requires root)"
fi
echo '```'
echo

echo "### 8. Runtimes & Build Tools"
echo
echo '```text'
for bin in crun runc runsc mmdebstrap debootstrap go sqlite3 zstd; do
  if have "$bin"; then
    echo "--- $bin ($(command -v "$bin")) ---"
    case "$bin" in
      crun|runc|runsc|mmdebstrap|debootstrap|zstd) "$bin" --version ;;
      go) "$bin" version ;;
      sqlite3) "$bin" --version ;;
    esac
  else
    echo "--- $bin: NOT INSTALLED ---"
  fi
done
grep -E '^(Seccomp|NoNewPrivs):' /proc/self/status || true
echo '```'
