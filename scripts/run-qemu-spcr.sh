#!/usr/bin/env bash
# Console UART discovery test: boot the BIOS image with NO rk.uart= override and
# a synthetic ACPI SPCR (16550, system-memory GAS at $SPCR_BASE) injected via
# QEMU -acpitable. Passes when the kernel reports the SPCR UART as its MMIO
# console and still completes the normal self-test run (exit 0x10). QEMU has no
# MMIO 16550 on x86, so writes to the window are ignored; this checks the
# SPCR parse/install path that real Nitro .metal hosts take.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPCR_BASE="${SPCR_BASE:-0xe0000000}"
OUT="${JOB_OUT:-$ROOT/target}"; mkdir -p "$OUT"
DATA="$ROOT/target/spcr-test.bin"
mkdir -p "$ROOT/target"
python3 - "$DATA" "$SPCR_BASE" <<'EOF'
import struct, sys
path, base = sys.argv[1], int(sys.argv[2], 0)
# SPCR body after the 36-byte SDT header (ACPI SPCR rev 2, 80-byte table).
body = struct.pack('<B3x', 0)                      # interface type: full 16550
body += struct.pack('<BBBBQ', 0, 8, 0, 1, base)     # GAS: system memory, 8-bit, byte access
body += struct.pack('<BBI', 0, 0, 0)                # interrupt type, PC-AT IRQ, GSI
body += struct.pack('<BBBBB', 7, 0, 1, 3, 0)        # 115200 8N1, no flow control, VT-UTF8, reserved
body += struct.pack('<HHBBBIB', 0xffff, 0xffff, 0, 0, 0, 0, 0)  # PCI dev/vendor (0xffff = not PCI), bus/dev/fn/flags/segment
body += b'\0' * (80 - 36 - len(body))
open(path, 'wb').write(body)
EOF
LOG="$OUT/qemu-spcr.serial.log"
set +e
BIOS_KERNEL_CMDLINE= QEMU_EXTRA_ARGS="-acpitable sig=SPCR,rev=2,data=$DATA" \
  "$ROOT/scripts/run-qemu-bios.sh" > "$LOG" 2>&1
rc=$?
set -e
want=$(printf '[rust-kernel] MMIO console uart at %#x stride 1' "$SPCR_BASE")
if [[ $rc -ne 0 ]]; then echo "FAIL: boot rc=$rc (log $LOG)"; tail -20 "$LOG"; exit 1; fi
if ! grep -aqF "$want" "$LOG"; then
  echo "FAIL: SPCR UART not installed; expected: $want (log $LOG)"; grep -a 'console uart\|rk-early' "$LOG"; exit 1
fi
echo "PASS: SPCR console discovered ($want) and self-tests passed"
