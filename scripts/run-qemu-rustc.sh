#!/usr/bin/env bash
# Boot rust-kernel in QEMU (1.5 GiB RAM + 512 MiB NVMe rootfs) and run REAL `rustc --version` in Ring 3!
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ ! -f "$ROOT/target/rustc-rootfs.tar" ]]; then
  "$ROOT/scripts/build-rustc-rootfs.sh"
fi

rustup run stable cargo build --release -p boot-uefi --target x86_64-unknown-uefi
ESP="$ROOT/target/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"

NVME_IMG="$ROOT/target/nvme-rustc.img"
truncate -s 400M "$NVME_IMG"
dd if="$ROOT/target/rustc-rootfs.tar" of="$NVME_IMG" bs=512 seek=100 conv=notrunc status=none

set +e
qemu-system-x86_64 \
  -machine q35 -enable-kvm -cpu host \
  -smp 2 -m 2048M \
  -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
  -drive format=raw,file=fat:rw:"$ESP" \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -no-reboot
rc=$?
set -e
[[ "$rc" -eq 33 ]] && exit 0
echo "QEMU exited with code: $rc" >&2
exit "$rc"
