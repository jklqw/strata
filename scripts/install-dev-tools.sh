#!/usr/bin/env bash
set -euo pipefail

# Install pinned developer tools into ~/.local/{go,bin} with SHA-256 verification
# against both pinned expected hashes and official upstream checksum files.
# Sources for all expected hashes are documented in docs/dev-vm.md.

BIN_DIR="${HOME}/.local/bin"
GO_INSTALL_ROOT="${HOME}/.local"
mkdir -p "${BIN_DIR}" "${GO_INSTALL_ROOT}"

GO_VERSION="1.27.4"
GO_SHA256_AMD64="7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840"
GO_SHA256_ARM64="3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92"

GOLANGCI_LINT_VERSION="2.15.0"
GOLANGCI_LINT_SHA256_AMD64="9b7fe6a6bf6334b98decf8d86b11415ea7889afdabdd1959fdce23af2a9ebcea"
GOLANGCI_LINT_SHA256_ARM64="b4d8f17068b35ee6060cc2f69a16fb48740d706fbba81661c318649c114a6998"

GITLEAKS_VERSION="8.30.1"
GITLEAKS_SHA256_AMD64="551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"
GITLEAKS_SHA256_ARM64="e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"

LIMA_VERSION="2.3.0"
LIMA_SHA256_X86_64="cc8ba97f1c801b899f7c9eda9919dfc4ce4fa2c140c53e5add15aa2d0a1936f9"
LIMA_SHA256_AARCH64="7e295d243d9b9439fa05628500daff4371a6861cc7e995ac4af4a0781f736cc6"

GOVULNCHECK_VERSION="v1.10.0"

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)
    go_arch="amd64"
    gitleaks_arch="x64"
    lima_arch="x86_64"
    go_sha="$GO_SHA256_AMD64"
    golangci_sha="$GOLANGCI_LINT_SHA256_AMD64"
    gitleaks_sha="$GITLEAKS_SHA256_AMD64"
    lima_sha="$LIMA_SHA256_X86_64"
    ;;
  aarch64|arm64)
    go_arch="arm64"
    gitleaks_arch="arm64"
    lima_arch="aarch64"
    go_sha="$GO_SHA256_ARM64"
    golangci_sha="$GOLANGCI_LINT_SHA256_ARM64"
    gitleaks_sha="$GITLEAKS_SHA256_ARM64"
    lima_sha="$LIMA_SHA256_AARCH64"
    ;;
  *)
    echo "ERROR: unsupported architecture $arch" >&2
    exit 1
    ;;
esac

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

verify_with_upstream_list() {
  local artifact="$1"
  local file="$2"
  local checksums_url="$3"
  local pinned_sha="$4"

  curl -fsSL "$checksums_url" -o "${tmpdir}/checksums.txt"
  local upstream_sha
  upstream_sha="$(awk -v name="$artifact" '$2 == name {print $1; exit}' "${tmpdir}/checksums.txt")"
  if [ -z "$upstream_sha" ] || [ "$upstream_sha" != "$pinned_sha" ]; then
    echo "ERROR: checksum mismatch for ${artifact}: upstream='${upstream_sha}' pinned='${pinned_sha}'" >&2
    exit 1
  fi
  echo "${pinned_sha}  ${file}" | sha256sum -c -
}

if ! command -v go >/dev/null 2>&1 || [ "$(go version | awk '{print $3}')" != "go${GO_VERSION}" ]; then
  echo "Installing go${GO_VERSION}..."
  tarball="go${GO_VERSION}.linux-${go_arch}.tar.gz"
  curl -fsSL "https://dl.google.com/go/${tarball}" -o "${tmpdir}/${tarball}"
  upstream_go_sha="$(curl -fsSL "https://dl.google.com/go/${tarball}.sha256" | tr -d '[:space:]')"
  if [ "$upstream_go_sha" != "$go_sha" ]; then
    echo "ERROR: Go checksum mismatch: upstream='${upstream_go_sha}' pinned='${go_sha}'" >&2
    exit 1
  fi
  echo "${go_sha}  ${tmpdir}/${tarball}" | sha256sum -c -
  rm -rf "${GO_INSTALL_ROOT}/go"
  tar -C "${GO_INSTALL_ROOT}" -xzf "${tmpdir}/${tarball}"
  ln -sf "${GO_INSTALL_ROOT}/go/bin/go" "${BIN_DIR}/go"
  ln -sf "${GO_INSTALL_ROOT}/go/bin/gofmt" "${BIN_DIR}/gofmt"
fi

if ! command -v golangci-lint >/dev/null 2>&1 || ! golangci-lint --version | grep -q "version ${GOLANGCI_LINT_VERSION}"; then
  echo "Installing golangci-lint v${GOLANGCI_LINT_VERSION}..."
  artifact="golangci-lint-${GOLANGCI_LINT_VERSION}-linux-${go_arch}.tar.gz"
  base="https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}"
  curl -fsSL "${base}/${artifact}" -o "${tmpdir}/${artifact}"
  verify_with_upstream_list "$artifact" "${tmpdir}/${artifact}" "${base}/golangci-lint-${GOLANGCI_LINT_VERSION}-checksums.txt" "$golangci_sha"
  tar -C "$tmpdir" -xzf "${tmpdir}/${artifact}"
  install -m 0755 "${tmpdir}/golangci-lint-${GOLANGCI_LINT_VERSION}-linux-${go_arch}/golangci-lint" "${BIN_DIR}/golangci-lint"
fi

if ! command -v gitleaks >/dev/null 2>&1 || [ "$(gitleaks version | sed 's/^v//')" != "${GITLEAKS_VERSION}" ]; then
  echo "Installing gitleaks v${GITLEAKS_VERSION}..."
  artifact="gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz"
  base="https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}"
  curl -fsSL "${base}/${artifact}" -o "${tmpdir}/${artifact}"
  verify_with_upstream_list "$artifact" "${tmpdir}/${artifact}" "${base}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" "$gitleaks_sha"
  tar -C "$tmpdir" -xzf "${tmpdir}/${artifact}" gitleaks
  install -m 0755 "${tmpdir}/gitleaks" "${BIN_DIR}/gitleaks"
fi

if ! command -v limactl >/dev/null 2>&1 || ! limactl --version | grep -q "${LIMA_VERSION}"; then
  echo "Installing limactl v${LIMA_VERSION}..."
  artifact="lima-${LIMA_VERSION}-Linux-${lima_arch}.tar.gz"
  base="https://github.com/lima-vm/lima/releases/download/v${LIMA_VERSION}"
  curl -fsSL "${base}/${artifact}" -o "${tmpdir}/${artifact}"
  verify_with_upstream_list "$artifact" "${tmpdir}/${artifact}" "${base}/SHA256SUMS" "$lima_sha"
  tar -C "${HOME}/.local" -xzf "${tmpdir}/${artifact}"
fi

if ! command -v govulncheck >/dev/null 2>&1; then
  echo "Installing govulncheck ${GOVULNCHECK_VERSION}..."
  GOBIN="${BIN_DIR}" "${BIN_DIR}/go" install "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}"
fi

echo "All pinned dev tools installed and verified."
