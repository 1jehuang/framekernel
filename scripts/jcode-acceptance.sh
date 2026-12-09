#!/usr/bin/env bash
# Honest Jcode acceptance on the cloud runner: build Jcode from source inside
# the guest, then run the exec-worker tool workflow on that build.
# Inputs come from scripts/stage-jcode-workload.sh, pre-synced to the runner
# (scripts/cloud-qemu.sh --rev REV scripts/jcode-acceptance.sh).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export JCODE_INPUT_STAGE="${JCODE_INPUT_STAGE:-/srv/rk/guppy/jstage}"
unset JCODE_PREBUILT
# The from-source build is ~400 crates at --jobs 1 under the guest kernel:
# well past run-qemu-rustc.sh's 30 min default (first run timed out at 86).
export QEMU_TIMEOUT_SECONDS="${QEMU_TIMEOUT_SECONDS:-9000}"
# One Jcode build per runner at a time: each guest peaks at ~12-16 GiB RSS and
# two of them plus other jobs global-OOM'd the 30 GiB c8i.4xlarge (2026-12-03,
# qemu SIGKILLed mid-build). Lock lives on the runner's shared /srv/rk.
if [[ -d /srv/rk && -z "${JCODE_NO_LOCK:-}" ]]; then
  exec 8>/srv/rk/jcode-acceptance.lock
  flock -n 8 || { echo "[jcode-acceptance] another Jcode build holds the runner; waiting"; flock 8; }
fi
if [[ -n ${JOB_OUT:-} ]]; then
  # Reserve this job's stream before staging starts. Never publish a log
  # left in target/ by a previous boot if this build fails before QEMU.
  out=$(cd -- "$JOB_OUT" && pwd -P) || exit 1
  export RUSTC_QEMU_SERIAL_LOG="$out/qemu-rustc.serial.log"
  (set -C; : > "$RUSTC_QEMU_SERIAL_LOG") || exit 1
fi
exec "$ROOT/scripts/run-qemu-rustc.sh"
