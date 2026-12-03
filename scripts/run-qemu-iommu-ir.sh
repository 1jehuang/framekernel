#!/usr/bin/env bash
# VT-d interrupt remapping acceptance: boot with an emulated intel-iommu that
# advertises IR + queued invalidation. The kernel must enable QI, install an
# all-blocked IRTE table with compatibility-format interrupts blocked, turn IR
# on, keep DMA translation working through QI flushes, and still pass.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-iommu-ir-serial.log"
mkdir -p "$ROOT/target"
set +e
IOMMU=ir "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
grep -q 'interrupt remapping on' "$LOG" || { echo "FAIL: IR not enabled" >&2; exit 1; }
grep -q 'lacks interrupt remapping' "$LOG" && { echo "FAIL: unit reported no IR" >&2; exit 1; }
grep -q 'invalidation queue error' "$LOG" && { echo "FAIL: QI error" >&2; exit 1; }
[[ $rc -eq 0 ]] || { echo "FAIL: kernel suite rc=$rc" >&2; exit 1; }
echo "PASS: VT-d interrupt remapping on (deny-by-default IRTEs, compat blocked), suite rc=0"
