#!/usr/bin/env bash
set -euo pipefail

# Local DEV/TEST launcher for stratad + strata-console inside the strata-dev Lima VM.
# NOTE: If you updated deploy/vm/lima.yaml to add the 127.0.0.1:8088 portForward,
# restart or recreate the VM once (`./scripts/vm.sh down && ./scripts/vm.sh up`).

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

if [[ "${1:-}" == "stop" ]]; then
  echo "Stopping strata-console and dev stratad inside strata-dev..."
  ./scripts/vm.sh exec sudo bash -c '
    for f in /run/strata-dev-console/console.pid /run/strata-dev-console/stratad.pid; do
      if [ -f "$f" ]; then
        kill "$(cat "$f")" 2>/dev/null || true
        rm -f "$f"
      fi
    done
  '
  echo "Stopped."
  exit 0
fi

echo "[1/3] Building Linux binaries (stratad, strata, strata-init, strata-console)..."
export PATH="$HOME/.local/go/bin:$HOME/.local/bin:$PATH"
make build

echo "[2/3] Ensuring strata-dev VM is running..."
./scripts/vm.sh up

echo "[3/3] Starting dev stratad + strata-console inside strata-dev..."
./scripts/vm.sh exec sudo bash -euo pipefail -c '
  STATE_DIR="/var/lib/strata/dev-console"
  RUN_DIR="/run/strata-dev-console"
  BIN_DIR="/workspace/strata/bin"
  mkdir -p "$STATE_DIR/blobs" "$RUN_DIR"
  chmod 0700 "$STATE_DIR" "$RUN_DIR"

  # Stop any prior dev-console instance cleanly.
  for f in "$RUN_DIR/console.pid" "$RUN_DIR/stratad.pid"; do
    if [ -f "$f" ]; then
      kill "$(cat "$f")" 2>/dev/null || true
      rm -f "$f"
    fi
  done

  KEY_FILE="$STATE_DIR/master.key"
  if [ ! -f "$KEY_FILE" ]; then
    umask 077
    head -c 32 /dev/urandom > "$KEY_FILE"
    chmod 0600 "$KEY_FILE"
    echo "Created local master key at $KEY_FILE (mode 0600)."
  fi

  CFG_FILE="$STATE_DIR/config.yaml"
  cat > "$CFG_FILE" <<EOF
server:
  unix_socket: $RUN_DIR/strata.sock
  socket_mode: "0660"
data_dir: $STATE_DIR/data
runtime:
  driver: crun
quota:
  mode: xfs-prjquota
  proj_id_base: 40000
checkpoint:
  blobstore:
    type: localfs
    local_dir: $STATE_DIR/blobs
  keys:
    provider: local
    master_key_file: $KEY_FILE
EOF

  mkdir -p "$STATE_DIR/data"
  nohup "$BIN_DIR/stratad" --config "$CFG_FILE" > "$RUN_DIR/stratad.log" 2>&1 &
  echo $! > "$RUN_DIR/stratad.pid"

  for _ in $(seq 1 40); do
    if [ -S "$RUN_DIR/strata.sock" ]; then break; fi
    sleep 0.25
  done
  if [ ! -S "$RUN_DIR/strata.sock" ]; then
    echo "ERROR: stratad socket did not appear. Tail of stratad.log:" >&2
    tail -n 40 "$RUN_DIR/stratad.log" >&2 || true
    exit 1
  fi

  TOKEN_FILE="$RUN_DIR/console.token"
  nohup "$BIN_DIR/strata-console" \
    --listen 127.0.0.1:8088 \
    --daemon "unix://$RUN_DIR/strata.sock" \
    --token-file "$TOKEN_FILE" \
    > "$RUN_DIR/console.log" 2>&1 &
  echo $! > "$RUN_DIR/console.pid"

  for _ in $(seq 1 40); do
    if [ -f "$TOKEN_FILE" ]; then break; fi
    sleep 0.1
  done

  TOKEN="$(tr -d "\r\n" < "$TOKEN_FILE")"
  echo ""
  echo "=============================================================="
  echo "  Strata Test Console is running inside strata-dev!"
  echo "  Open on your host: http://127.0.0.1:8088/login?token=$TOKEN"
  echo "  Token file (VM):   $TOKEN_FILE (mode 0600)"
  echo "  Daemon logs (VM):  $RUN_DIR/stratad.log"
  echo "  Console logs (VM): $RUN_DIR/console.log"
  echo "  Stop:              ./scripts/dev-console.sh stop"
  echo "=============================================================="
'
