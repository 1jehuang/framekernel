#!/usr/bin/env bash
# P0.5 NMI acceptance: a test build (feature nmi-user-test) where AP 1 sends
# the BSP an NMI about every 200 us for the whole boot suite, so NMIs land in
# Ring 3 user tasks and in kernel code. Passes only if the full suite still
# exits 0x10, NMIs interrupted Ring 3, and the kernel-context NMI IPI to the
# AP was taken on that AP's own IST2 stack.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-nmi-serial.log"
mkdir -p "$ROOT/target"
SMP=2 FEATURES=nmi-user-test "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
[[ $rc -eq 0 ]] || { echo "FAIL: suite rc=$rc" >&2; exit 1; }
line=$(grep -o 'P0.5 NMI totals: [0-9]* taken, [0-9]* in Ring 3' "$LOG" | tail -1)
[[ -n "$line" ]] || { echo "FAIL: no NMI totals line" >&2; exit 1; }
taken=$(sed -E 's/.*: ([0-9]+) taken.*/\1/' <<<"$line")
user=$(sed -E 's/.*, ([0-9]+) in Ring 3/\1/' <<<"$line")
(( taken > 100 && user > 0 )) || { echo "FAIL: $line" >&2; exit 1; }
grep -q 'P0.5 NMI IPI: taken on own IST2 by 1/1 APs' "$LOG" || { echo "FAIL: AP IST2" >&2; exit 1; }
ham=$(grep -o 'P0.5 NMI hammer: .*' "$LOG" | tail -1)
[[ "$ham" == *"status=0 "* ]] || { echo "FAIL: hammer: $ham" >&2; exit 1; }
fin=$(grep -o 'P0.5 NMI paranoid GS: .*' "$LOG" | tail -1)
[[ "$fin" == *"bad=0 none=0"* ]] || { echo "FAIL: GS not a valid kernel slot: $fin" >&2; exit 1; }
[[ "$fin" =~ at_syscall_entry=([1-9][0-9]*) ]] || { echo "FAIL: no NMI hit syscall_entry before swapgs: $fin" >&2; exit 1; }
echo "$ham"
echo "$fin"
echo "PASS: $taken NMIs ($user in Ring 3) during the full suite, AP NMI on IST2, suite rc=0"
