#!/usr/bin/env bash
# SMP3b: the full rustc acceptance under -smp 4. Ring 3 tasks run on APs, so
# sched_probe's CPU hog must be preempted by the AP's own LAPIC tick and its
# cross-CPU SIGKILL must land (resched IPI -> preempt_user), or the probe hangs.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUSTC_SMP=4 "$ROOT/scripts/run-qemu-rustc.sh"
LOG="${RUSTC_QEMU_SERIAL_LOG:-${RUSTC_QEMU_RUN_DIR:-$ROOT/target}/qemu-rustc.serial.log}"
line=$(grep -F 'scheduler acceptance: pingpong/hog/futex passed' "$LOG" | head -n1)
ticks=$(sed -nE 's/.* ap_ticks=([0-9]+).*/\1/p' <<<"$line")
if [[ -z "$ticks" || "$ticks" -eq 0 ]]; then
  echo "FAIL: no AP preempt ticks under -smp 4 (ap_ticks=${ticks:-missing})" >&2
  exit 1
fi
# SMP4: the probe's hog and ping-pong processes must have been current on
# two CPUs at the same time (not merely time-sliced on one).
overlap=$(sed -nE 's/.* overlap=([0-9]+).*/\1/p' <<<"$line")
if [[ -z "$overlap" || "$overlap" -lt 2 ]]; then
  echo "FAIL: user processes never overlapped on 2 CPUs (overlap=${overlap:-missing})" >&2
  exit 1
fi
# No missed kick into tickless idle: an AP's cross-process FUTEX_WAKE of
# the halted BSP root must IPI it (median wake latency < 2 ms).
if ! grep -Fq 'idle kick: AP futex wake of the halted BSP root status=0' "$LOG"; then
  echo "FAIL: BSP missed the AP futex wake kick (see sched_probe xwake)" >&2
  exit 1
fi
grep -F 'sched_probe xwake' "$LOG" | tail -n1 || true
echo "PASS: rustc acceptance under -smp 4, AP preempt ticks=$ticks overlap=$overlap"
