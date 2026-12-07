#!/usr/bin/env bash
# Matched Jcode metal benchmark: guest (aws-metal-boot-test.sh) and AL2023
# (aws-linux-baseline.sh) on the same .metal type, booting the same Jcode
# rootfs tar. Every acceptance.d/*.run in the tar (incl. 60/61 jcode specs) is
# timed with identical argv: 1 warm-up + SAMPLES on both sides.
# usage: JCODE_TAR=<run-qemu-rustc.sh JCODE_INPUT_STAGE rootfs tar> scripts/aws-jcode-bench.sh [preflight|guest|linux|both]
# jcode-bench enables sampling of *-jcode-* specs (skipped under plain
# jcode-workload, which only runs the one-shot acceptance build).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WHAT="${1:-both}"
case "$WHAT" in guest|linux|both|preflight) ;; *) echo 'expected guest, linux, both or preflight' >&2; exit 2 ;; esac
[[ $# -le 1 ]] || { echo 'too many arguments' >&2; exit 2; }
export SAMPLES="${SAMPLES:-7}"
[[ "$SAMPLES" =~ ^([1-9][0-9]{0,2}|1000)$ ]] || { echo 'SAMPLES must be 1..1000 (decimal)' >&2; exit 2; }
export RK_WORKLOAD_SAMPLES="$SAMPLES"
# Limit this matched benchmark to its existing 90-minute workload budget.
# Reject arithmetic expressions and leading zeroes before invoking a backend.
export MAX_WAIT_SECS="${MAX_WAIT_SECS:-5400}" GUARD_GRACE_SECS="${GUARD_GRACE_SECS:-180}"
[[ "$MAX_WAIT_SECS" =~ ^[1-9][0-9]{0,3}$ ]] && (( MAX_WAIT_SECS <= 5400 )) || { echo 'MAX_WAIT_SECS must be 1..5400' >&2; exit 2; }
[[ "$GUARD_GRACE_SECS" =~ ^(0|[1-9][0-9]{0,2})$ ]] && (( GUARD_GRACE_SECS <= 180 )) || { echo 'GUARD_GRACE_SECS must be 0..180' >&2; exit 2; }
: "${JCODE_TAR:?set JCODE_TAR to the Jcode rootfs tar}"
[[ -f "$JCODE_TAR" ]] || { echo "missing $JCODE_TAR" >&2; exit 2; }
# Consume the entire listing: grep -q closes the pipe early on large valid
# archives (SIGPIPE under pipefail), and can miss a corrupt trailing member.
tar -tf "$JCODE_TAR" | grep -E '^(\./)?workspace/acceptance\.d/[^/]*jcode[^/]*\.run$' >/dev/null \
  || { echo "invalid archive or missing workspace Jcode run spec: $JCODE_TAR" >&2; exit 2; }
[[ "$WHAT" != preflight ]] || { echo 'PASS: Jcode workload archive preflight (no AWS calls)'; exit 0; }
export AWS_METAL_TYPE="${AWS_METAL_TYPE:-c7i.metal-24xl}" ROOTFS_TAR="$JCODE_TAR"
if [[ "$WHAT" == guest || "$WHAT" == both ]]; then
  BIOS_FEATURES="workload-bench,jcode-workload,jcode-bench" BOOT_MODE=bios \
    MAX_WAIT_SECS="${MAX_WAIT_SECS:-5400}" "$ROOT/scripts/aws-metal-boot-test.sh" &
  G=$!
fi
if [[ "$WHAT" == linux || "$WHAT" == both ]]; then
  MAX_WAIT_SECS="${MAX_WAIT_SECS:-5400}" "$ROOT/scripts/aws-linux-baseline.sh" &
  L=$!
fi
rc=0
[[ -n "${G:-}" ]] && { wait "$G" || rc=1; }
[[ -n "${L:-}" ]] && { wait "$L" || rc=1; }
exit $rc
