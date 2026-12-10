#!/usr/bin/env bash
# SMP3b: the full rustc acceptance under -smp 4. Ring 3 tasks run on APs, so
# sched_probe's CPU hog must be preempted by the AP's own LAPIC tick and its
# cross-CPU SIGKILL must land (resched IPI -> preempt_user), or the probe hangs.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUSTC_SMP=4 "$ROOT/scripts/run-qemu-rustc.sh"
LOG="${RUSTC_QEMU_SERIAL_LOG:-${RUSTC_QEMU_RUN_DIR:-$ROOT/target}/qemu-rustc.serial.log}"
mapfile -t markers < <(grep -aF '[rust-kernel] scheduler acceptance:' "$LOG")
pattern='^\[rust-kernel\] scheduler acceptance: pingpong/hog/futex passed preempts=[0-9]+ switches=[0-9]+ ap_ticks=([1-9][0-9]*) overlap=([2-4])$'
if [[ ${#markers[@]} != 1 || ! ${markers[0]%$'\r'} =~ $pattern ]]; then
  echo 'FAIL: expected one scheduler result with positive AP ticks and overlap on 2 to 4 CPUs' >&2
  exit 1
fi
ticks=${BASH_REMATCH[1]} overlap=${BASH_REMATCH[2]}
# No missed kick into tickless idle: an AP's cross-process FUTEX_WAKE of
# the halted BSP root must IPI it (median wake latency < 2 ms).
mapfile -t wakes < <(grep -aF '[rust-kernel] idle kick: AP futex wake of the halted BSP root' "$LOG")
wake_pattern='^\[rust-kernel\] idle kick: AP futex wake of the halted BSP root status=0 masked_halts=[0-9]+$'
if [[ ${#wakes[@]} != 1 || ! ${wakes[0]%$'\r'} =~ $wake_pattern ]]; then
  echo 'FAIL: expected one complete successful AP futex wake receipt' >&2
  exit 1
fi
grep -F 'sched_probe xwake' "$LOG" | tail -n1 || true
echo "PASS: rustc acceptance under -smp 4, AP preempt ticks=$ticks overlap=$overlap"
