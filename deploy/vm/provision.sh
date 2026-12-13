#!/usr/bin/env bash
set -euo pipefail

# Provision an Ubuntu 24.04 dev VM for Strata with:
# - cgroup v2 verification
# - XFS loopback volume at /var/lib/strata with prjquota enabled
# - OCI runtimes: crun, runc, runsc (gVisor)
# - Networking/quota/image tools: nftables, iproute2, xfsprogs, mmdebstrap, debootstrap
# - Go toolchain matching .tool-versions (1.27.5)

export DEBIAN_FRONTEND=noninteractive

# Pinned versions and expected checksums (recorded in docs/dev-vm.md)
GO_VERSION="${STRATA_GO_VERSION:-1.27.5}"
# Source: https://dl.google.com/go/go1.27.5.linux-{amd64,arm64}.tar.gz.sha256 (and https://go.dev/dl/?mode=json)
GO_SHA256_AMD64="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
GO_SHA256_ARM64="6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb"

RUNSC_VERSION="${STRATA_RUNSC_VERSION:-20261207.4}"
# Source: https://gvisor.dev/archive.key (PGP fingerprint 6F1DF85E3A71C24918E727D56FC6D554E32BD943)
GVISOR_ARCHIVE_SHA256="757d2ebdf00cdc5661f88443e2bea848d3e2ded0780cbcd2d811be05e0c1d5dd"
GVISOR_ARCHIVE_FPR="6F1DF85E3A71C24918E727D56FC6D554E32BD943"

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

installed_runsc="$(dpkg-query -W -f='${Version}' runsc 2>/dev/null || true)"
if [ "$installed_runsc" != "$RUNSC_VERSION" ]; then
  echo "[strata-vm] Installing gVisor runsc=${RUNSC_VERSION} from signed apt repo..."
  tmp_key="$(mktemp)"
  curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors https://gvisor.dev/archive.key -o "$tmp_key"
  echo "${GVISOR_ARCHIVE_SHA256}  ${tmp_key}" | sha256sum -c -
  actual_fpr="$(gpg --show-keys --with-colons "$tmp_key" | awk -F: '/^fpr:/ {print $10; exit}')"
  if [ "$actual_fpr" != "$GVISOR_ARCHIVE_FPR" ]; then
    echo "ERROR: gVisor PGP fingerprint mismatch: got ${actual_fpr}, expected ${GVISOR_ARCHIVE_FPR}" >&2
    rm -f "$tmp_key"
    exit 1
  fi
  gpg --batch --yes --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg "$tmp_key"
  rm -f "$tmp_key"
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
    > /etc/apt/sources.list.d/gvisor.list
  apt-get update -y
  apt-get install -y --no-install-recommends "runsc=${RUNSC_VERSION}"
fi

if ! command -v go >/dev/null 2>&1 || [ "$(go version | awk '{print $3}')" != "go${GO_VERSION}" ]; then
  echo "[strata-vm] Installing Go ${GO_VERSION}..."
  arch="$(dpkg --print-architecture)"
  case "$arch" in
    amd64)
      go_arch="amd64"
      expected_go_sha256="${GO_SHA256_AMD64}"
      ;;
    arm64)
      go_arch="arm64"
      expected_go_sha256="${GO_SHA256_ARM64}"
      ;;
    *) echo "ERROR: unsupported arch $arch" >&2; exit 1 ;;
  esac
  go_tar="/tmp/go${GO_VERSION}.linux-${go_arch}.tar.gz"
  go_sha_file="/tmp/go${GO_VERSION}.linux-${go_arch}.tar.gz.sha256"
  curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors "https://dl.google.com/go/go${GO_VERSION}.linux-${go_arch}.tar.gz" -o "$go_tar"
  curl -fsSL --retry 5 --retry-delay 2 --retry-all-errors "https://dl.google.com/go/go${GO_VERSION}.linux-${go_arch}.tar.gz.sha256" -o "$go_sha_file"
  upstream_sha256="$(tr -d '[:space:]' < "$go_sha_file")"
  if [ "$upstream_sha256" != "$expected_go_sha256" ]; then
    echo "ERROR: Go upstream checksum (${upstream_sha256}) differs from pinned checksum (${expected_go_sha256})" >&2
    rm -f "$go_tar" "$go_sha_file"
    exit 1
  fi
  echo "${expected_go_sha256}  ${go_tar}" | sha256sum -c -
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "$go_tar"
  rm -f "$go_tar" "$go_sha_file"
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
