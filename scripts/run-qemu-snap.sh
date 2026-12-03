#!/usr/bin/env bash
# QEMU correctness run of the live-snapshot bench in rk mode (snap_bench via
# /proc/rk/snapshot inside the rustc acceptance boot). Small by default; the
# metal numbers come from SNAP_BENCH=1 aws-4way-bench.sh.
# usage: scripts/run-qemu-snap.sh [SIZES_MB] [SAMPLES]   (e.g. via cloud-qemu.sh)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export SNAP_BENCH=1 SNAP_SIZES="${1:-100}" SNAP_SAMPLES="${2:-5}" SNAP_RSS_MB="${SNAP_RSS_MB:-64}"
LOG="${JOB_OUT:-$ROOT/target}/snap-qemu.log"
rc=0
"$ROOT/scripts/run-qemu-rustc.sh" 2>&1 | tee "$LOG" || rc=$?
echo "--- snap table ---"
SAMPLES="$SNAP_SAMPLES" python3 "$ROOT/scripts/snap-table.py" "$LOG"
n=$(grep -c "\[rk-snap\] snap_[0-9]*m_thaw sample=[0-9]* rc=0" "$LOG" || true)
for s in $SNAP_SIZES; do
  grep -q "scripted acceptance 70-snap-${s}m passed" "$LOG" || { echo "[snap-qemu] FAIL: 70-snap-${s}m not passed"; rc=1; }
done
echo "[snap-qemu] thaw samples=$n rc=$rc"
exit $rc
