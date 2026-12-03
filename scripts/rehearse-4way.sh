#!/usr/bin/env bash
# End-to-end rehearsal of the 4-way metal pipeline on the existing cloud-qemu
# runner, launching NO new instances: part 1 (rehearse-4way-job.sh) builds the
# real inputs at REV and runs rk in QEMU; part 2 (rehearse-4way-host.sh) runs
# the real rendered baseline user-data on the runner host; then every table
# (bench/snap/forkrss) is generated exactly as aws-4way-bench.sh does, and
# missing markers, parser paths and empty rows are reported.
# Correctness only: QEMU/runner numbers must not be published.
# usage: scripts/rehearse-4way.sh REV [SAMPLES (default 3)]
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[[ $# -ge 1 ]] || { echo "usage: $0 REV [SAMPLES]" >&2; exit 2; }
REV=$(git -C "$ROOT" rev-parse --short=12 "$1^{commit}") || exit 2; N=${2:-3}
OUT="$ROOT/target/rehearse-$(date +%Y%m%d-%H%M%S)-$REV"; mkdir -p "$OUT"
echo "[rehearse] rev=$REV samples=$N out=$OUT"
"$ROOT/scripts/cloud-qemu.sh" --rev "$REV" scripts/rehearse-4way-job.sh "samples=$N" > "$OUT/job.log" 2>&1
J=$(sed -nE 's/.*\[rk-job\] ([^ ]+) rc=.*/\1/p' "$OUT/job.log" | tail -1)
[[ -n $J ]] || { echo "[rehearse] part 1 did not run (see $OUT/job.log)"; exit 1; }
cp "$ROOT/target/cloud-qemu/$J/"{rk-console.log,linux.ud,gvisor.ud,fc.ud} "$OUT/" 2>/dev/null
grep -a '\[rehearse\]' "$OUT/job.log"
H=/srv/rk/jobs/$J/stage
# Part 2 needs part 1's runner (job dir): never let ssh launch a fresh one.
export RK_NO_LAUNCH=1
"$ROOT/scripts/cloud-qemu.sh" ssh "test -d $H" || { echo "[rehearse] runner or $H gone (replaced between steps?): rerun"; exit 1; }
"$ROOT/scripts/cloud-qemu.sh" ssh "bash $H/rehearse-4way-host.sh $H" 2>&1 | tee "$OUT/host.log"
"$ROOT/scripts/cloud-qemu.sh" ssh "cd $H && tar -c *.log" | tar -x -C "$OUT"
"$ROOT/scripts/cloud-qemu.sh" ssh "sudo rm -rf $H" || true
cd "$OUT"
{ SAMPLES=$N python3 "$ROOT/scripts/bench-table.py" rk-console.log linux.log gvisor.log fc.log
  echo; echo "### Live snapshot"; SAMPLES=$N python3 "$ROOT/scripts/snap-table.py" rk-console.log linux.log gvisor.log fc.log
  echo; echo "### Fork latency vs RSS"; SAMPLES=30 python3 "$ROOT/scripts/forkrss-table.py" rk-console.log linux.log gvisor.log fc.log
} > table.md 2> table.err
cat table.md table.err
