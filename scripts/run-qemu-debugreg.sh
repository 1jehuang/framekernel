#!/usr/bin/env bash
# P0.5 debug-register hygiene: the default suite must pass and the BSP must
# report DR0-3/6/7 reset with DR7 disarmed (APs run the same reset on bring-up).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-debugreg-serial.log"
mkdir -p "$ROOT/target"
set +e
"$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
[[ $rc -eq 0 ]] || { echo "FAIL: kernel suite rc=$rc" >&2; exit 1; }
grep -q 'debug registers reset: DR7=0x400 disarmed=true' "$LOG" ||
  { echo "FAIL: DR7 not reset/disarmed" >&2; exit 1; }
echo "PASS: debug registers reset and disarmed, suite rc=0"
