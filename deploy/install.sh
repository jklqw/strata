#!/usr/bin/env bash
# Idempotent Strata installer and upgrader (§S083).
# Never overwrites an existing config.yaml or master.key.
set -euo pipefail

BIN_DIR="/usr/local/bin"
CONFIG_DIR="/etc/strata"
DATA_DIR="/var/lib/strata"
SYSTEMD_DIR="/etc/systemd/system"
TMPFILES_DIR="/etc/tmpfiles.d"
SRC_BIN_DIR="bin"
UPGRADE=0
DRY_RUN=0
NO_SYSTEMD=0
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: deploy/install.sh [options]
  --bin-dir DIR       Target directory for stratad, strata, strata-init (default: /usr/local/bin)
  --config-dir DIR    Target directory for config.yaml (default: /etc/strata)
  --data-dir DIR      Data directory for Strata state (default: /var/lib/strata)
  --systemd-dir DIR   Target directory for systemd units (default: /etc/systemd/system)
  --tmpfiles-dir DIR  Target directory for tmpfiles.d config (default: /etc/tmpfiles.d)
  --src-bin-dir DIR   Directory containing built binaries (default: <repo>/bin)
  --upgrade           Atomic upgrade: back up existing binaries, swap, restart, verify health
  --no-systemd        Skip installing systemd units / daemon-reload / restart
  --dry-run           Print actions without modifying the host
  -h, --help          Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin-dir) BIN_DIR="$2"; shift 2 ;;
    --config-dir) CONFIG_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --systemd-dir) SYSTEMD_DIR="$2"; shift 2 ;;
    --tmpfiles-dir) TMPFILES_DIR="$2"; shift 2 ;;
    --src-bin-dir) SRC_BIN_DIR="$2"; shift 2 ;;
    --upgrade) UPGRADE=1; shift ;;
    --no-systemd) NO_SYSTEMD=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ "$SRC_BIN_DIR" != /* ]]; then
  SRC_BIN_DIR="${REPO_ROOT}/${SRC_BIN_DIR}"
fi

run() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

log() {
  printf '[strata-install] %s\n' "$*"
}

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: install.sh must run as root (or use --dry-run)." >&2
  exit 1
fi

for b in stratad strata strata-init; do
  if [[ ! -x "${SRC_BIN_DIR}/${b}" && "$DRY_RUN" -eq 0 ]]; then
    echo "ERROR: missing executable ${SRC_BIN_DIR}/${b} (run 'make build' first)." >&2
    exit 1
  fi
done

# 1. Ensure system group 'strata' exists.
if ! getent group strata >/dev/null 2>&1; then
  log "Creating system group 'strata'"
  run groupadd --system strata
fi

# 2. Ensure data/config/bin directories exist with documented permissions.
log "Ensuring directories: ${BIN_DIR}, ${CONFIG_DIR}, ${DATA_DIR}"
run mkdir -p "${BIN_DIR}" "${CONFIG_DIR}" "${DATA_DIR}/keys"
run chmod 0750 "${CONFIG_DIR}"
run chown root:strata "${CONFIG_DIR}"
run chmod 0711 "${DATA_DIR}"
run chmod 0700 "${DATA_DIR}/keys"

# 3. Back up existing binaries on --upgrade.
BACKUP_DIR=""
if [[ "$UPGRADE" -eq 1 ]]; then
  TS="$(date -u +%Y%m%dT%H%M%SZ)"
  BACKUP_DIR="${BIN_DIR}/.strata-backup-${TS}"
  log "Upgrade mode: backing up existing binaries to ${BACKUP_DIR}"
  run mkdir -p "${BACKUP_DIR}"
  run chmod 0700 "${BACKUP_DIR}"
  for b in stratad strata strata-init; do
    if [[ -f "${BIN_DIR}/${b}" ]]; then
      run cp -a "${BIN_DIR}/${b}" "${BACKUP_DIR}/${b}"
    fi
  done
fi

# 4. Atomically install binaries (temp file + rename).
for b in stratad strata strata-init; do
  tmp="${BIN_DIR}/.${b}.tmp.$$"
  log "Installing ${BIN_DIR}/${b}"
  run install -m 0755 -o root -g root "${SRC_BIN_DIR}/${b}" "${tmp}"
  run mv -f "${tmp}" "${BIN_DIR}/${b}"
done

# 5. Generate local master key only if absent (never overwrite).
MASTER_KEY="${DATA_DIR}/keys/master.key"
if [[ ! -f "${MASTER_KEY}" ]]; then
  log "Generating local master key at ${MASTER_KEY} (mode 0600)"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] generate 32-byte key -> ${MASTER_KEY}"
  else
    tmp_key="${MASTER_KEY}.tmp.$$"
    (umask 077 && head -c 32 /dev/urandom > "${tmp_key}")
    chown root:root "${tmp_key}"
    chmod 0600 "${tmp_key}"
    mv -n "${tmp_key}" "${MASTER_KEY}"
    rm -f "${tmp_key}"
  fi
else
  log "Keeping existing master key ${MASTER_KEY}"
fi

# 6. Install config.yaml only if absent (never overwrite existing config).
CONFIG_FILE="${CONFIG_DIR}/config.yaml"
if [[ ! -f "${CONFIG_FILE}" ]]; then
  log "Installing default config to ${CONFIG_FILE} (mode 0640 root:strata)"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] render ${REPO_ROOT}/config.example.yaml -> ${CONFIG_FILE}"
  else
    install -m 0640 -o root -g strata "${REPO_ROOT}/config.example.yaml" "${CONFIG_FILE}"
  fi
else
  log "Keeping existing config ${CONFIG_FILE}"
fi

# 7. Install systemd units and tmpfiles configuration.
if [[ "$NO_SYSTEMD" -eq 0 ]]; then
  log "Installing systemd units into ${SYSTEMD_DIR}"
  run mkdir -p "${SYSTEMD_DIR}" "${TMPFILES_DIR}"
  run install -m 0644 -o root -g root "${REPO_ROOT}/deploy/strata-daemon.slice" "${SYSTEMD_DIR}/strata-daemon.slice"
  run install -m 0644 -o root -g root "${REPO_ROOT}/deploy/stratad.service" "${SYSTEMD_DIR}/stratad.service"
  run install -m 0644 -o root -g root "${REPO_ROOT}/deploy/strata.tmpfiles.conf" "${TMPFILES_DIR}/strata.conf"
  if command -v systemd-tmpfiles >/dev/null 2>&1; then
    run systemd-tmpfiles --create "${TMPFILES_DIR}/strata.conf"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    run systemctl daemon-reload
    if [[ "$UPGRADE" -eq 1 ]] && systemctl is-active --quiet stratad.service 2>/dev/null; then
      log "Restarting stratad.service for upgrade"
      run systemctl restart stratad.service
      if [[ "$DRY_RUN" -eq 0 ]]; then
        OK=0
        for _ in $(seq 1 30); do
          if "${BIN_DIR}/strata" doctor >/dev/null 2>&1; then
            OK=1
            break
          fi
          sleep 1
        done
        if [[ "$OK" -ne 1 ]]; then
          echo "ERROR: post-upgrade health check failed!" >&2
          echo "Rollback with:" >&2
          echo "  for b in stratad strata strata-init; do cp -a '${BACKUP_DIR}/\${b}' '${BIN_DIR}/\${b}'; done" >&2
          echo "  systemctl restart stratad.service" >&2
          exit 1
        fi
      fi
    fi
  fi
fi

log "Done."
if [[ "$UPGRADE" -eq 0 && "$NO_SYSTEMD" -eq 0 ]]; then
  log "Next: edit ${CONFIG_FILE}, then run: systemctl enable --now stratad.service && strata doctor"
fi
