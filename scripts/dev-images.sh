#!/usr/bin/env bash
set -euo pipefail

# Build the Ubuntu 24.04 base image (ubuntu-24.04@1.0.1) and the 5 composable
# toolchain layers (go, node-lts, python-3.12, jdk-21, rust) into the DEV
# daemon's isolated data directory (/var/lib/strata/dev-console/data).
#
# Never touches /var/lib/strata/cache/itest-ubuntu2404 or any other data dir.
#
# Usage:
#   ./scripts/dev-images.sh              # Start in background inside strata-dev VM (default)
#   ./scripts/dev-images.sh --foreground # Run in foreground inside strata-dev VM (tees to log)
#   ./scripts/dev-images.sh status       # Show progress and tail log

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

MODE="background"
case "${1:-}" in
  ""|--background) MODE="background" ;;
  --foreground) MODE="foreground" ;;
  status) MODE="status" ;;
  -h|--help)
    sed -n '3,13p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  *)
    echo "ERROR: Unknown argument '${1}'. Expected --background, --foreground, or status." >&2
    exit 2
    ;;
esac

if [[ "$MODE" == "status" ]]; then
  ./scripts/vm.sh exec sudo bash -c '
    PID_FILE="/run/strata-dev-console/dev-images.pid"
    LOG_FILE="/run/strata-dev-console/dev-images.log"
    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
      echo "STATUS: RUNNING (pid $(cat "$PID_FILE"))"
    else
      echo "STATUS: NOT RUNNING"
    fi
    if [ -f "$LOG_FILE" ]; then
      echo "--- tail -n 30 $LOG_FILE ---"
      tail -n 30 "$LOG_FILE"
    else
      echo "No log file at $LOG_FILE yet."
    fi
  '
  exit 0
fi

export PATH="$HOME/.local/go/bin:$HOME/.local/bin:$PATH"
if [ ! -x bin/stratad ] || [ ! -x bin/strata ] || [ ! -x bin/strata-init ]; then
  echo "Building binaries first..."
  make build
fi

echo "Ensuring strata-dev VM is running..."
./scripts/vm.sh up

# Ensure the dev stratad daemon is up (uses ONLY /var/lib/strata/dev-console).
./scripts/vm.sh exec sudo bash -euo pipefail -c '
  STATE_DIR="/var/lib/strata/dev-console"
  RUN_DIR="/run/strata-dev-console"
  BIN_DIR="/workspace/strata/bin"
  mkdir -p "$STATE_DIR/blobs" "$STATE_DIR/data" "$RUN_DIR"
  chmod 0711 "$STATE_DIR" "$STATE_DIR/data"
  chmod 0700 "$STATE_DIR/blobs" "$RUN_DIR"

  KEY_FILE="$STATE_DIR/master.key"
  if [ ! -f "$KEY_FILE" ]; then
    umask 077
    head -c 32 /dev/urandom > "$KEY_FILE"
    chmod 0600 "$KEY_FILE"
  fi

  CFG_FILE="$STATE_DIR/config.yaml"
  if [ ! -f "$CFG_FILE" ]; then
    cat > "$CFG_FILE" <<EOF
data_dir: $STATE_DIR/data
listen:
  unix: $RUN_DIR/strata.sock
runtime:
  driver: crun
  root: $RUN_DIR/runtime
quota:
  mode: xfs-prjquota
  proj_id_base: 40000
blobstore:
  type: localfs
  localfs:
    path: $STATE_DIR/blobs
keys:
  type: local
  local:
    master_key_file: $KEY_FILE
EOF
  fi

  if [ ! -S "$RUN_DIR/strata.sock" ]; then
    echo "Starting dev stratad for image builds..."
    nohup "$BIN_DIR/stratad" --config "$CFG_FILE" > "$RUN_DIR/stratad.log" 2>&1 &
    echo $! > "$RUN_DIR/stratad.pid"
    for _ in $(seq 1 60); do
      [ -S "$RUN_DIR/strata.sock" ] && break
      sleep 0.25
    done
    if [ ! -S "$RUN_DIR/strata.sock" ]; then
      echo "ERROR: dev stratad socket did not appear. Tail of stratad.log:" >&2
      tail -n 30 "$RUN_DIR/stratad.log" >&2 || true
      exit 1
    fi
  fi
'

if [[ "$MODE" == "background" ]]; then
  ./scripts/vm.sh exec sudo bash -euo pipefail -c '
    RUN_DIR="/run/strata-dev-console"
    PID_FILE="$RUN_DIR/dev-images.pid"
    LOG_FILE="$RUN_DIR/dev-images.log"
    WORKER="$RUN_DIR/dev-images-worker.sh"

    if [ -f "$PID_FILE" ] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
      echo "Image build already running (pid $(cat "$PID_FILE"))."
      echo "Check progress: ./scripts/dev-images.sh status"
      echo "Log (VM):       $LOG_FILE"
      exit 0
    fi

    cat > "$WORKER" <<'"'"'EOF'"'"'
#!/usr/bin/env bash
set -euo pipefail
cd /workspace/strata
BIN="/workspace/strata/bin/strata"
SOCK="unix:///run/strata-dev-console/strata.sock"
START_TS="$(date +%s)"

ts() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }

echo "[$(ts)] Starting DEV image build (data_dir=/var/lib/strata/dev-console/data)"
echo "[$(ts)] Expected duration: ~15-25 min total (base ~11-20 min, 5 toolchains ~4-8 min)."
echo "[$(ts)] NOTE: Idempotent — already-sealed verified layers are skipped automatically."

step_build() {
  local label="$1"
  local recipe="$2"
  local eta="$3"
  echo ""
  echo "[$(ts)] === Building $label (rough ETA: $eta) ==="
  local t0
  t0="$(date +%s)"
  "$BIN" --host "$SOCK" image build --recipe "$recipe" --wait=true
  echo "[$(ts)] === Finished $label in $(( $(date +%s) - t0 ))s ==="
}

step_build "base ubuntu-24.04@1.0.1" "images/base/ubuntu-24.04.yaml" "11-20 min"
step_build "toolchain go"            "images/toolchains/go.yaml"       "1-2 min"
step_build "toolchain node-lts"      "images/toolchains/node-lts.yaml" "1-2 min"
step_build "toolchain python-3.12"   "images/toolchains/python-3.12.yaml" "1-2 min"
step_build "toolchain jdk-21"        "images/toolchains/jdk-21.yaml"   "2-4 min"
step_build "toolchain rust"          "images/toolchains/rust.yaml"     "2-4 min"

echo ""
echo "[$(ts)] === Sealed Layers ==="
"$BIN" --host "$SOCK" image layers
echo ""
echo "[$(ts)] === Registered Images ==="
"$BIN" --host "$SOCK" image ls
echo ""
echo "[$(ts)] === Verifying ubuntu-24.04@1.0.1 ==="
if ! "$BIN" --host "$SOCK" image verify ubuntu-24.04@1.0.1; then
  echo "[$(ts)] strata image verify hit default client timeout; retrying with 300s Unix socket timeout..."
  curl -sf --unix-socket "/run/strata-dev-console/strata.sock" --max-time 300 -X POST "http://unix/v1/images/ubuntu-24.04@1.0.1:verify"
  echo ""
fi

echo ""
echo "[$(ts)] ALL DEV IMAGES BUILT & VERIFIED in $(( $(date +%s) - START_TS ))s."
EOF
    chmod 0700 "$WORKER"
    nohup "$WORKER" > "$LOG_FILE" 2>&1 &
    echo $! > "$PID_FILE"
    echo "=============================================================="
    echo "  Dev image build started in background (pid $(cat "$PID_FILE"))."
    echo "  Rough ETA: 15-25 min total (base ~11-20 min, 5 toolchains ~4-8 min)."
    echo "  Check progress: ./scripts/dev-images.sh status"
    echo "  Tail log:       ./scripts/vm.sh exec sudo tail -f $LOG_FILE"
    echo "  When finished, refresh the console Images page."
    echo "=============================================================="
  '
else
  ./scripts/vm.sh exec sudo bash -euo pipefail -c '
    cd /workspace/strata
    LOG_FILE="/run/strata-dev-console/dev-images.log"
    PID_FILE="/run/strata-dev-console/dev-images.pid"
    BIN="/workspace/strata/bin/strata"
    SOCK="unix:///run/strata-dev-console/strata.sock"
    echo $$ > "$PID_FILE"
    trap "rm -f $PID_FILE" EXIT
    {
      START_TS="$(date +%s)"
      ts() { date -u +"%Y-%m-%dT%H:%M:%SZ"; }
      echo "[$(ts)] Starting DEV image build in foreground (data_dir=/var/lib/strata/dev-console/data)"
      for pair in \
        "base ubuntu-24.04@1.0.1|images/base/ubuntu-24.04.yaml|11-20 min" \
        "toolchain go|images/toolchains/go.yaml|1-2 min" \
        "toolchain node-lts|images/toolchains/node-lts.yaml|1-2 min" \
        "toolchain python-3.12|images/toolchains/python-3.12.yaml|1-2 min" \
        "toolchain jdk-21|images/toolchains/jdk-21.yaml|2-4 min" \
        "toolchain rust|images/toolchains/rust.yaml|2-4 min"
      do
        IFS="|" read -r label recipe eta <<< "$pair"
        echo ""
        echo "[$(ts)] === Building $label (rough ETA: $eta) ==="
        t0="$(date +%s)"
        "$BIN" --host "$SOCK" image build --recipe "$recipe" --wait=true
        echo "[$(ts)] === Finished $label in $(( $(date +%s) - t0 ))s ==="
      done
      echo ""
      echo "[$(ts)] === Sealed Layers ==="
      "$BIN" --host "$SOCK" image layers
      echo ""
      echo "[$(ts)] === Registered Images ==="
      "$BIN" --host "$SOCK" image ls
      echo ""
      echo "[$(ts)] === Verifying ubuntu-24.04@1.0.1 ==="
      if ! "$BIN" --host "$SOCK" image verify ubuntu-24.04@1.0.1; then
        echo "[$(ts)] strata image verify hit default client timeout; retrying with 300s Unix socket timeout..."
        curl -sf --unix-socket "/run/strata-dev-console/strata.sock" --max-time 300 -X POST "http://unix/v1/images/ubuntu-24.04@1.0.1:verify"
        echo ""
      fi
      echo ""
      echo "[$(ts)] ALL DEV IMAGES BUILT & VERIFIED in $(( $(date +%s) - START_TS ))s."
    } 2>&1 | tee "$LOG_FILE"
  '
fi
