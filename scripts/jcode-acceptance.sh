#!/usr/bin/env bash
# Honest Jcode acceptance on the cloud runner: build Jcode from source inside
# the guest, then run the exec-worker tool workflow on that build.
# Inputs come from scripts/stage-jcode-workload.sh, pre-synced to the runner
# (scripts/cloud-qemu.sh --rev REV scripts/jcode-acceptance.sh).
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export JCODE_INPUT_STAGE="${JCODE_INPUT_STAGE:-/srv/rk/guppy/jstage}"
unset JCODE_PREBUILT
"$ROOT/scripts/run-qemu-rustc.sh"; rc=$?
[[ -n "${JOB_OUT:-}" ]] && cp "$ROOT"/target/*serial*.log "$JOB_OUT/" 2>/dev/null
exit $rc
