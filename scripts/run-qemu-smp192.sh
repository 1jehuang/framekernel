#!/usr/bin/env bash
# .metal-sized boot: -smp 192 (c8a.metal-24xl CPU count). Catches
# AP-count-scaled limits that -smp 2/4 never reach, e.g. the stack-guard
# owned-table buffer (fixed 64 panicked "too many guard tables" here; the
# 64-cap mutant is killed by this gate, see 1ea7627).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
N=${SMP_METAL:-192}
LOG="$ROOT/target/qemu-smp$N-serial.log"
mkdir -p "$ROOT/target"
set +e
SMP=$N MEM=1G "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
A=$((N - 1))
[[ $rc -eq 0 ]] || { echo "FAIL: kernel suite rc=$rc at -smp $N" >&2; exit 1; }
grep -q "SMP bring-up ok: $N/$N CPUs online" "$LOG" || { echo "FAIL: not all $N CPUs online" >&2; exit 1; }
grep -q "P0.5 syscall stacks: $A distinct per-AP guarded stacks" "$LOG" || { echo "FAIL: per-AP guarded stacks" >&2; exit 1; }
grep -q "P0.5 trap tables: $A APs with private TSS/IST" "$LOG" || { echo "FAIL: per-AP TSS/IST" >&2; exit 1; }
grep -q "P0.5 AP Ring 3: gate open, $A/$A APs armed, user ELF exited 42 on $A/$A APs" "$LOG" ||
  { echo "FAIL: Ring 3 on every AP" >&2; exit 1; }
echo "PASS: -smp $N, $A guarded APs, Ring 3 on all, suite rc=0"
