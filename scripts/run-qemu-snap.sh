#!/usr/bin/env bash
# QEMU correctness run of the live-snapshot bench in rk mode (snap_bench via
# /proc/rk/snapshot inside the rustc acceptance boot). Small by default; the
# metal numbers come from SNAP_BENCH=1 aws-4way-bench.sh.
# usage: scripts/run-qemu-snap.sh [SIZES_MB] [SAMPLES]   (e.g. via cloud-qemu.sh)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Positional args win, then env (SNAP_SIZES/SNAP_SAMPLES, forwarded by cloud-qemu.sh).
export SNAP_BENCH=1 SNAP_SIZES="${1:-${SNAP_SIZES:-100}}" SNAP_SAMPLES="${2:-${SNAP_SAMPLES:-5}}" SNAP_RSS_MB="${SNAP_RSS_MB:-64}"
echo "[snap-qemu] effective sizes=$SNAP_SIZES samples=$SNAP_SAMPLES rss_mb=$SNAP_RSS_MB"
LOG="${JOB_OUT:-$ROOT/target}/snap-qemu.log"
rc=0
"$ROOT/scripts/run-qemu-rustc.sh" 2>&1 | tee "$LOG" || rc=$?
echo "--- snap table ---"
SAMPLES="$SNAP_SAMPLES" python3 "$ROOT/scripts/snap-table.py" "$LOG"
read -ra sizes <<<"$SNAP_SIZES"
python3 "$ROOT/scripts/check-snap-samples.py" "$LOG" "$SNAP_SAMPLES" "${sizes[@]}" --rss-mb "$SNAP_RSS_MB" || rc=1
for s in $SNAP_SIZES; do
  grep -q "scripted acceptance 70-snap-${s}m passed" "$LOG" || { echo "[snap-qemu] FAIL: 70-snap-${s}m not passed"; rc=1; }
done
exit $rc
