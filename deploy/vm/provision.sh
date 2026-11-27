#!/usr/bin/env bash
set -euo pipefail

# Provision an Ubuntu 24.04 dev VM for Strata with:
# - cgroup v2 verification
# - XFS loopback volume at /var/lib/strata with prjquota enabled
# - OCI runtimes: crun, runc, runsc (gVisor)
# - Networking/quota/image tools: nftables, iproute2, xfsprogs, mmdebstrap, debootstrap
# - Go toolchain matching .tool-versions (1.27.4)

export DEBIAN_FRONTEND=noninteractive

GO_VERSION="${STRATA_GO_VERSION:-1.27.4}"
STRATA_XFS_IMG="${STRATA_XFS_IMG:-/var/lib/strata-xfs.img}"
STRATA_XFS_SIZE="${STRATA_XFS_SIZE:-20G}"
STRATA_DATA_DIR="${STRATA_DATA_DIR:-/var/lib/strata}"

echo "[strata-vm] Checking cgroup v2 unified hierarchy..."
if [ "$(stat -fc %T /sys/fs/cgroup)" != "cgroup2fs" ]; then
  echo "ERROR: cgroup2fs not mounted at /sys/fs/cgroup" >&2
  exit 1
fi

echo "[strata-vm] Installing base packages..."
apt-get update -y
apt-get install -y --no-install-recommends \
  acl \
  apt-transport-https \
  attr \
  build-essential \
  ca-certificates \
  crun \
  curl \
  debootstrap \
  gnupg \
  iproute2 \
  iptables \
  jq \
  make \
  mmdebstrap \
  nftables \
  quota \
  runc \
  sqlite3 \
  uidmap \
  xfsprogs \
  zstd

if ! command -v runsc >/dev/null 2>&1; then
  echo "[strata-vm] Installing gVisor (runsc) from official apt repo..."
  curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
    > /etc/apt/sources.list.d/gvisor.list
  apt-get update -y
  apt-get install -y --no-install-recommends runsc
fi

if ! command -v go >/dev/null 2>&1 || [ "$(go version | awk '{print $3}')" != "go${GO_VERSION}" ]; then
  echo "[strata-vm] Installing Go ${GO_VERSION}..."
  arch="$(dpkg --print-architecture)"
  case "$arch" in
    amd64) go_arch="amd64" ;;
    arm64) go_arch="arm64" ;;
    *) echo "ERROR: unsupported arch $arch" >&2; exit 1 ;;
  esac
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${go_arch}.tar.gz" -o /tmp/go.tar.gz
  rm -rf /usr/local/go
  tar -C /usr/local -xzf /tmp/go.tar.gz
  rm -f /tmp/go.tar.gz
  ln -sf /usr/local/go/bin/go /usr/local/bin/go
  ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
fi

echo "[strata-vm] Configuring XFS loopback disk (${STRATA_XFS_SIZE}) with prjquota at ${STRATA_DATA_DIR}..."
mkdir -p "${STRATA_DATA_DIR}"
if [ ! -f "${STRATA_XFS_IMG}" ]; then
  truncate -s "${STRATA_XFS_SIZE}" "${STRATA_XFS_IMG}"
  mkfs.xfs -f -m crc=1,finobt=1 "${STRATA_XFS_IMG}"
fi

if ! grep -qF "${STRATA_DATA_DIR}" /etc/fstab; then
  echo "${STRATA_XFS_IMG} ${STRATA_DATA_DIR} xfs loop,rw,prjquota,nofail 0 0" >> /etc/fstab
fi

if ! mountpoint -q "${STRATA_DATA_DIR}"; then
  mount "${STRATA_DATA_DIR}"
fi

target_bytes="$(numfmt --from=iec "${STRATA_XFS_SIZE}")"
cur_bytes="$(stat -c %s "${STRATA_XFS_IMG}")"
if [ "$cur_bytes" -lt "$target_bytes" ]; then
  echo "[strata-vm] Growing ${STRATA_XFS_IMG} from ${cur_bytes} to ${target_bytes} bytes..."
  truncate -s "${STRATA_XFS_SIZE}" "${STRATA_XFS_IMG}"
  loop_dev="$(findmnt -n -o SOURCE "${STRATA_DATA_DIR}")"
  losetup -c "${loop_dev}"
  xfs_growfs "${STRATA_DATA_DIR}"
fi

# Verify XFS project quota is active
if [ "$(stat -fc %T "${STRATA_DATA_DIR}")" != "xfs" ]; then
  echo "ERROR: ${STRATA_DATA_DIR} is not XFS" >&2
  exit 1
fi
xfs_quota -x -c 'state' "${STRATA_DATA_DIR}"
touch /etc/projects /etc/projid

echo "[strata-vm] Verifying installed toolchain & runtimes..."
go version
crun --version
runc --version
runsc --version
nft --version
echo "[strata-vm] Provisioning complete."
