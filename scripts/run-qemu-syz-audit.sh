#!/usr/bin/env bash
# K-b1 coverage campaign: run-qemu-syz.sh on a `uaccess-ledger` audit kernel,
# which panics on any per-syscall user re-fetch, so syzkaller programs over
# every enabled syscall (fuzz/syzkaller/enabled.txt) exercise the copy-once
# ledger. Cloud runner only:
#   scripts/cloud-qemu.sh --rev REV scripts/run-qemu-syz-audit.sh [batches] [per-batch] [seed]
set -euo pipefail
export RK_FEATURES=uaccess-ledger
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="${SYZ_RUN_DIR:-$ROOT/target/syz-run}"
# Keep every batch's serial log (a ledger panic before the first program
# leaves no crash file otherwise).
keep() { [[ -n ${JOB_OUT:-} ]] && for l in "$RUN"/b/*/serial.log; do
  [[ -f $l ]] && cp "$l" "$JOB_OUT/serial-$(basename "$(dirname "$l")").log"; done; true; }
trap keep EXIT
"$ROOT/scripts/run-qemu-syz.sh" "$@"
