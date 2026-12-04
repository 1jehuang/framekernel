#!/usr/bin/env bash
# stall-run.sh STALL_SECS LOG CMD [ARGS...]
# Runs CMD with stdout+stderr appended to LOG. If LOG stops growing for
# STALL_SECS (frozen guest, KVM internal error that pauses the VM, QEMU wedged
# in any state), SIGKILLs CMD's whole process group and returns 125.
# Otherwise returns CMD's exit status. Polls at 1 Hz from a separate process,
# so the guest's measured timings are untouched.
set -u
(( $# >= 3 )) || { echo "usage: stall-run.sh STALL_SECS LOG CMD..." >&2; exit 2; }
S=$1 LOG=$2; shift 2
[[ $S =~ ^[0-9]+$ ]] && (( S > 0 )) || { echo "stall-run: bad STALL_SECS '$S'" >&2; exit 2; }
: >> "$LOG"
setsid "$@" >> "$LOG" 2>&1 &
P=$!
last=$(stat -c %s "$LOG"); idle=0
while kill -0 "$P" 2>/dev/null; do
  sleep 1
  now=$(stat -c %s "$LOG" 2>/dev/null || echo "$last")
  if [[ $now != "$last" ]]; then last=$now idle=0; else idle=$((idle + 1)); fi
  if (( idle >= S )); then
    echo "[stall-run] no output for ${S}s; killing pgid $P ($1)" >> "$LOG"
    echo "[stall-run] STALL: no output for ${S}s from $1 (log $LOG)" >&2
    kill -KILL -- "-$P" 2>/dev/null; wait "$P" 2>/dev/null
    exit 125
  fi
done
wait "$P"
