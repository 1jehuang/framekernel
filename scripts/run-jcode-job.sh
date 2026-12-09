#!/usr/bin/env bash
# Shared final launcher. Callers select source or diagnostic mode.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -n ${JOB_OUT:-} ]]; then
  # Reserve this job's stream before staging starts. Never publish a log
  # left in target/ by a previous boot if this build fails before QEMU.
  out=$(cd -- "$JOB_OUT" && pwd -P) || exit 1
  export RUSTC_QEMU_SERIAL_LOG="$out/qemu-rustc.serial.log"
  (set -C; : > "$RUSTC_QEMU_SERIAL_LOG") || exit 1
fi
exec "$ROOT/scripts/run-qemu-rustc.sh"
