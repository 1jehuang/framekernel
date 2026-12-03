#!/usr/bin/env bash
# Kernel stack guard acceptance: a test build overflows the depth-0 syscall
# stack on purpose. Passes only if the unmapped guard page turns the overflow
# into a #DF on IST1 (QEMU exit 0x10) instead of silently corrupting memory.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

TARGET_DIR="$ROOT/target/stackguard"
rustup run stable cargo build -p boot-uefi --target x86_64-unknown-uefi \
  --features stack-guard-test --target-dir "$TARGET_DIR"
ESP="$TARGET_DIR/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$TARGET_DIR/x86_64-unknown-uefi/debug/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"
LOG="$TARGET_DIR/serial.log"
NVME_IMG="$TARGET_DIR/nvme-scratch.img"
truncate -s 8M "$NVME_IMG"

set +e
timeout 120 qemu-system-x86_64 -machine q35 -smp 2 -m 256M -nographic \
  -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
  -drive format=raw,file=fat:rw:"$ESP" \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot > "$LOG" 2>&1
rc=$?
set -e
grep -a "stack-guard\|stack guards\|FATAL" "$LOG" || true
if [[ "$rc" -eq 33 ]] && grep -aq "kernel stack overflow into guard page" "$LOG"; then
  echo "stack guard acceptance: PASS"
  exit 0
fi
echo "stack guard acceptance: FAIL (qemu rc=$rc, serial: $LOG)" >&2
exit 1
