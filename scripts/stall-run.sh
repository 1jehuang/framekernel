#!/usr/bin/env bash
# stall-run.sh STALL_SECS LOG CMD [ARGS...]
# Runs CMD with stdout+stderr appended to LOG (LOG "-": streamed to our stdout,
# for pipelines like `run-qemu.sh | tee`). If the output stops growing for
# STALL_SECS (frozen guest, a KVM internal error that pauses the VM, QEMU
# wedged in any state), SIGKILLs CMD's whole process group and exits
# STALL_RC=117, printing "[stall-run] GATE STALL rc=117 ..." to stderr.
# Otherwise exits with CMD's status. Polls at 1 Hz from a separate process, so
# guest timings are untouched. On exit it prints the longest quiet gap seen
# ("[stall-run] max quiet Ns of STALL_SECS") so per-script limits stay grounded.
# STALL_SECS=0 disables the guard (CMD still runs, rc passes through).
set -u
STALL_RC=117
(( $# >= 3 )) || { echo "usage: stall-run.sh STALL_SECS LOG CMD..." >&2; exit 2; }
S=$1 LOG=$2; shift 2
[[ $S =~ ^[0-9]+$ ]] || { echo "stall-run: bad STALL_SECS '$S'" >&2; exit 2; }
STREAM=0 TMPD=
if [[ $LOG == - ]]; then
  STREAM=1; TMPD=$(mktemp -d); LOG=$TMPD/out
  trap 'rm -rf "$TMPD"' EXIT
fi
: >> "$LOG"
setsid "$@" >> "$LOG" 2>&1 < /dev/null &
P=$!
# If we are killed (outer timeout, ^C), take the detached group with us.
trap 'kill -KILL -- "-$P" 2>/dev/null; exit 143' TERM INT HUP
TP=
(( STREAM )) && { tail -n +1 -s 0.2 -f --pid="$P" "$LOG" & TP=$!; }
finish() { [[ -n $TP ]] && wait "$TP" 2>/dev/null; echo "[stall-run] max quiet ${maxq}s of ${S}s ($1)" >&2; }
last=$(stat -c %s "$LOG"); idle=0 maxq=0 name=${1##*/}
while kill -0 "$P" 2>/dev/null; do
  sleep 1
  now=$(stat -c %s "$LOG" 2>/dev/null || echo "$last")
  if [[ $now != "$last" ]]; then last=$now idle=0; else idle=$((idle + 1)); fi
  (( idle > maxq )) && maxq=$idle
  if (( S > 0 && idle >= S )); then
    (( STREAM )) || echo "[stall-run] GATE STALL rc=$STALL_RC: no output for ${S}s; killed pgid $P ($name)" >> "$LOG"
    kill -KILL -- "-$P" 2>/dev/null; wait "$P" 2>/dev/null
    finish "$name"
    echo "[stall-run] GATE STALL rc=$STALL_RC: no output for ${S}s from $name; killed its process group" >&2
    exit "$STALL_RC"
  fi
done
wait "$P"; rc=$?
finish "$name"
exit "$rc"
