#!/usr/bin/env bash
# P0.5 extended-state scrub: on a CPU with XSAVE+AVX (-cpu max), dirty XMM0,
# YMM0's upper half and MXCSR in Ring 0, load the initial image every fresh
# Ring 3 entry uses, and require all of them reset. Also runs the full suite.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="$ROOT/target/qemu-xstate-scrub-serial.log"
mkdir -p "$ROOT/target"
set +e
QEMU_EXTRA_ARGS="${QEMU_EXTRA_ARGS:--cpu max}" "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
rc=${PIPESTATUS[0]}
set -e
[[ $rc -eq 0 ]] || { echo "FAIL: kernel suite rc=$rc" >&2; exit 1; }
grep -q 'xstate scrub: initial image resets XMM/YMM/MXCSR ok=true control_detects_leak=true (xsave=true)' "$LOG" ||
  { echo "FAIL: extended state not scrubbed (or XSAVE path not exercised)" >&2; exit 1; }
echo "PASS: XMM/YMM/MXCSR reset by the initial Ring 3 image (XSAVE path), suite rc=0"
