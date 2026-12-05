#!/usr/bin/env bash
# P1.4 core scheduling on SMT siblings: boot with 2 cores x 2 threads, run the
# full suite (every Ring 3 entry/switch goes through hal::percpu::ring3_gate)
# and require the sibling probe: tenant B is held off CPU 0's SMT sibling while
# CPU 0 owns the core for tenant A, and runs once it is released.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-smt-coresched-serial.log"
mkdir -p "$ROOT/target"
python3 "$ROOT/scripts/verify-ring3-gate.py"
set +e
SMP="4,sockets=1,cores=2,threads=2" "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
[[ $rc -eq 0 ]] || { echo "FAIL: kernel suite rc=$rc" >&2; exit 1; }
grep -Eq 'P1.4 core-sched: CPU 0 \+ sibling CPU [0-9]+ \(2 threads/core\): tenant [0-9]+ held off while tenant [0-9]+ owned the core, ran after release \(waits=[1-9][0-9]*, leaked claims=0\)' "$LOG" ||
  { echo "FAIL: SMT core-scheduling probe" >&2; exit 1; }
grep -Eq 'P1.4 core-sched concurrent: tenant ([0-9]+) held CPU 0.s core while tenant ([0-9]+) ran Ring 3 on CPU [0-9]+ \(session tenant [0-9]+; owners [0-9]+/[0-9]+, leaked claims=0\)' "$LOG" ||
  { echo "FAIL: two tenants did not run concurrently on separate cores" >&2; exit 1; }
echo "PASS: SMT core scheduling (sibling exclusion + 2 tenants concurrent)"
