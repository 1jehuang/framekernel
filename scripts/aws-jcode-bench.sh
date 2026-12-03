#!/usr/bin/env bash
# Matched Jcode metal benchmark: guest (aws-metal-boot-test.sh) and AL2023
# (aws-linux-baseline.sh) on the same .metal type, booting the same Jcode
# rootfs tar. Every acceptance.d/*.run in the tar (incl. 60/61 jcode specs) is
# timed with identical argv: 1 warm-up + SAMPLES on both sides.
# usage: JCODE_TAR=<run-qemu-rustc.sh JCODE_INPUT_STAGE rootfs tar> scripts/aws-jcode-bench.sh [guest|linux|both]
# jcode-bench enables sampling of *-jcode-* specs (skipped under plain
# jcode-workload, which only runs the one-shot acceptance build).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
: "${JCODE_TAR:?set JCODE_TAR to the Jcode rootfs tar}"
[[ -f "$JCODE_TAR" ]] || { echo "missing $JCODE_TAR" >&2; exit 2; }
tar -tf "$JCODE_TAR" | grep -q 'workspace/acceptance.d/.*jcode.*\.run$' \
  || { echo "no *jcode*.run spec in $JCODE_TAR" >&2; exit 2; }
WHAT="${1:-both}"
export AWS_METAL_TYPE="${AWS_METAL_TYPE:-c7i.metal-24xl}" ROOTFS_TAR="$JCODE_TAR"
if [[ "$WHAT" == guest || "$WHAT" == both ]]; then
  BIOS_FEATURES="workload-bench,jcode-workload,jcode-bench" BOOT_MODE=bios \
    MAX_WAIT_SECS="${MAX_WAIT_SECS:-5400}" "$ROOT/scripts/aws-metal-boot-test.sh" &
  G=$!
fi
if [[ "$WHAT" == linux || "$WHAT" == both ]]; then
  SAMPLES="${SAMPLES:-7}" MAX_WAIT_SECS="${MAX_WAIT_SECS:-5400}" "$ROOT/scripts/aws-linux-baseline.sh" &
  L=$!
fi
rc=0
[[ -n "${G:-}" ]] && { wait "$G" || rc=1; }
[[ -n "${L:-}" ]] && { wait "$L" || rc=1; }
exit $rc
