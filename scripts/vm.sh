#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VM_NAME="${STRATA_VM_NAME:-strata-dev}"
VM_DRIVER="${VM_DRIVER:-auto}"

detect_driver() {
  if [ "$VM_DRIVER" != "auto" ]; then
    echo "$VM_DRIVER"
    return
  fi
  if command -v limactl >/dev/null 2>&1; then
    echo "lima"
  elif command -v vagrant >/dev/null 2>&1; then
    echo "vagrant"
  else
    echo "none"
  fi
}

driver="$(detect_driver)"
cmd="${1:-help}"
shift || true

case "$driver" in
  lima)
    case "$cmd" in
      up)
        if limactl list --format '{{.Name}}' 2>/dev/null | grep -qx "$VM_NAME"; then
          limactl start --tty=false --timeout 25m "$VM_NAME"
        else
          limactl start --tty=false --timeout 25m --name="$VM_NAME" --param "repoDir=${REPO_ROOT}" "${REPO_ROOT}/deploy/vm/lima.yaml"
        fi
        ;;
      shell)
        exec limactl shell --workdir /workspace/strata "$VM_NAME" "$@"
        ;;
      exec)
        exec limactl shell --workdir /workspace/strata "$VM_NAME" -- "$@"
        ;;
      test)
        exec limactl shell --workdir /workspace/strata "$VM_NAME" -- sudo -E STRATA_ITEST=1 make itest
        ;;
      down)
        limactl stop "$VM_NAME"
        ;;
      *)
        echo "Usage: $0 {up|shell|exec <cmd>|test|down}" >&2
        exit 2
        ;;
    esac
    ;;
  vagrant)
    export VAGRANT_CWD="${REPO_ROOT}/deploy/vm"
    case "$cmd" in
      up) vagrant up ;;
      shell) exec vagrant ssh ;;
      exec) exec vagrant ssh -c "cd /workspace/strata && $*" ;;
      test) exec vagrant ssh -c "cd /workspace/strata && sudo -E STRATA_ITEST=1 make itest" ;;
      down) vagrant halt ;;
      *)
        echo "Usage: $0 {up|shell|exec <cmd>|test|down}" >&2
        exit 2
        ;;
    esac
    ;;
  none)
    echo "ERROR: Neither 'limactl' nor 'vagrant' was found in PATH." >&2
    echo "Install Lima (https://lima-vm.io) or Vagrant and re-run. See docs/dev-vm.md." >&2
    exit 1
    ;;
  *)
    echo "ERROR: Unknown VM_DRIVER '$driver' (expected auto, lima, or vagrant)." >&2
    exit 2
    ;;
esac
