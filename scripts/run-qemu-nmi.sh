#!/usr/bin/env bash
# P0.5 NMI acceptance: a test build (feature nmi-user-test) where AP 1 sends
# the BSP an NMI about every 200 us for the whole boot suite, so NMIs land in
# Ring 3 user tasks and in kernel code. Passes only if the full suite still
# exits 0x10, NMIs interrupted Ring 3, and the kernel-context NMI IPI to the
# AP was taken on that AP's own IST2 stack.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mkdir -p "$ROOT/target"
receipt=$(mktemp -d "$ROOT/target/nmi.XXXXXXXX")
LOG="$receipt/serial.log"
echo "NMI serial evidence: $LOG"
SMP=2 FEATURES=nmi-user-test "$ROOT/scripts/run-qemu.sh" | tee "$LOG"
python3 "$ROOT/scripts/check-nmi-receipt.py" "$LOG"
