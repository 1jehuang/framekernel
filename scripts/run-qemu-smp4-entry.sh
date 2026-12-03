#!/usr/bin/env bash
# P0.5 AP entry under -smp 4. Boot: every AP must come up with
# SYSCALL disabled (EFER.SCE clear, so `syscall` on an AP is #UD rather than
# an entry onto the BSP's global syscall stack), no Ring 3 entry may be
# attempted off the BSP, and the full user suite (syscall-heavy, preemptive
# switching, TLB shootdowns to all APs) must still pass. Then the gate opens
# and each AP runs a Ring 3 ELF whose syscalls must enter on that AP.
#
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-smp4-entry-serial.log"
mkdir -p "$ROOT/target"
set +e
SMP=4 "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
[[ $rc -eq 0 ]] || { echo "FAIL: kernel suite rc=$rc" >&2; exit 1; }
grep -q 'SMP bring-up ok: 4/4 CPUs online (BSP-only entry: 3 APs SYSCALL off, 0 refused)' "$LOG" ||
  { echo "FAIL: BSP-only entry contract not established on all 3 APs" >&2; exit 1; }
grep -q 'P0.5 syscall stacks: 3 distinct per-AP guarded stacks' "$LOG" ||
    { echo "FAIL: per-AP syscall stacks" >&2; exit 1; }
grep -q 'P0.5 trap tables: 3 APs with private TSS/IST (#DF, NMI, RSP0), NMI gate ok=true' "$LOG" ||
    { echo "FAIL: per-AP TSS/IST" >&2; exit 1; }
grep -q 'P0.5 NMI IPI: taken on own IST2 by 3/3 APs (kernel context)' "$LOG" ||
    { echo "FAIL: NMI IPI on AP IST2" >&2; exit 1; }
grep -q 'TLB shootdown ok: acked by 3 APs' "$LOG" || { echo "FAIL: shootdown" >&2; exit 1; }
grep -q 'P0.5 percpu: ids consistent=true resched IPI acked by 3/3 APs, ap_entry_allowed=false' "$LOG" ||
  { echo "FAIL: per-CPU identity / resched IPI" >&2; exit 1; }
grep -q 'P0.5 AP Ring 3: gate open, 3/3 APs armed, user ELF exited 42 on 3/3 APs (9 syscalls, 0 on wrong CPU)' "$LOG" ||
  { echo "FAIL: Ring 3 + SYSCALL on every AP's own per-CPU entry" >&2; exit 1; }
echo "PASS: -smp 4, per-CPU ids + resched IPI on 3/3 APs, gate closed at boot (0 refused), then Ring 3 ELF + syscalls on 3/3 APs' own entry state, suite rc=0"
