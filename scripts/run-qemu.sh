#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# x86_64-unknown-uefi is a cross target (unsupported on justrust hosted), so build with rustup's cargo.
rustup run stable cargo build -p boot-uefi --target x86_64-unknown-uefi

ESP="$ROOT/target/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$ROOT/target/x86_64-unknown-uefi/debug/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
if [[ ! -f "$OVMF" ]]; then
  OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"
fi

NVME_IMG="$ROOT/target/nvme-scratch.img"
if [[ ! -f "$NVME_IMG" ]]; then
  truncate -s 1M "$NVME_IMG"
fi

set +e
qemu-system-x86_64 \
  -machine q35 \
  -m 256M \
  -nographic \
  -serial stdio \
  -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
  -drive format=raw,file=fat:rw:"$ESP" \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -no-reboot
rc=$?
set -e

# isa-debug-exit(0x10) exits QEMU with (0x10 << 1) | 1 = 33
if [[ "$rc" -eq 33 ]]; then
  exit 0
fi
echo "QEMU exited with unexpected code: $rc" >&2
exit "$rc"
