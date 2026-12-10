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
python3 "$ROOT/scripts/check-smt-receipt.py" "$LOG"
echo "PASS: SMT core scheduling (sibling exclusion + distinct core owners, remote Ring 3)"
