#!/usr/bin/env bash
# Diagnosis only: boot the rustc suite with a host-built Jcode staged in place
# of the guest build (scripts/cloud-qemu.sh --dirty scripts/diag-jcode-prebuilt.sh).
set -uo pipefail
unset JCODE_INPUT_STAGE
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The runner's --dirty sync skips files >20 MB, so the binary may be pre-staged
# on the runner's /srv/rk volume instead.
export JCODE_PREBUILT="$ROOT/jcode-diag.bin"
[[ -f $JCODE_PREBUILT ]] || JCODE_PREBUILT=/srv/rk/guppy/jcode-diag.bin
exec bash "$ROOT/scripts/run-jcode-job.sh"
