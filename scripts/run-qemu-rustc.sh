#!/usr/bin/env bash
# Boot the compiler acceptance suite in QEMU/KVM (2.5 GiB RAM, staged NVMe rootfs).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
"$ROOT/scripts/build-usertests.sh"
"$ROOT/scripts/build-rustc-rootfs.sh"

rustup run stable cargo build --release -p boot-uefi --target x86_64-unknown-uefi
ESP="$ROOT/target/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"

NVME_IMG="$ROOT/target/nvme-rustc.img"
truncate -s 1G "$NVME_IMG"
dd if="$ROOT/target/rustc-rootfs.tar" of="$NVME_IMG" bs=512 seek=100 conv=notrunc status=none

SERIAL_LOG="$ROOT/target/qemu-rustc.serial.log"
set +e
timeout "${QEMU_TIMEOUT_SECONDS:-180}" qemu-system-x86_64 \
  -machine q35 -enable-kvm -cpu host \
  -smp 2 -m 2560M \
  -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
  -drive format=raw,file=fat:rw:"$ESP" \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  -no-reboot 2>&1 | tee "$SERIAL_LOG"
rc=${PIPESTATUS[0]}
set -e
if [[ "$rc" -ne 33 ]]; then
  echo "QEMU exited with code: $rc (serial: $SERIAL_LOG)" >&2
  [[ "$rc" -ne 0 ]] || exit 1
  exit "$rc"
fi
for marker in \
  'SSE canary preserved across syscall + demand page fault!' \
  'fork acceptance: child write isolated and status reaped' \
  'spawn acceptance: Command::output cargo --version passed' \
  'linked std acceptance: compile + link + run + exact result passed' \
  'offline Cargo acceptance: path dependency + build.rs + executable + exact result passed'; do
  if ! grep -Fq "$marker" "$SERIAL_LOG"; then
    echo "Missing mandatory acceptance marker: $marker" >&2
    exit 1
  fi
done
echo "Compiler workload acceptance: PASS (serial: $SERIAL_LOG)"
