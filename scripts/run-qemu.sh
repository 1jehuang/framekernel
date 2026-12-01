#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# Build the real rustc x86_64-unknown-linux-musl Ring 3 usertest ELF64 binaries (no_std + full std)
mkdir -p "$ROOT/target"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C relocation-model=pic -C link-self-contained=no \
  -C link-arg=-nostdlib -C link-arg=-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/hello.rs" -o "$ROOT/target/usertest-hello.elf"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C strip=symbols -C target-feature=+crt-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/std_hello.rs" -o "$ROOT/target/usertest-std.elf"
rustup run stable rustc --edition=2024 --target x86_64-unknown-linux-musl -O \
  -C panic=abort -C strip=symbols -C target-feature=+crt-static \
  -C link-arg=-Wl,-Ttext-segment=0x8000000000 -C link-arg=-Wl,--build-id=none \
  "$ROOT/crates/usertest/mini_sh.rs" -o "$ROOT/target/usertest-mini-sh.elf"

# x86_64-unknown-uefi is a cross target (unsupported on justrust hosted), so build with rustup's cargo.
if [[ "${RELEASE:-0}" == "1" ]]; then
  rustup run stable cargo build --release -p boot-uefi --target x86_64-unknown-uefi
  EFI_BIN="$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi"
else
  rustup run stable cargo build -p boot-uefi --target x86_64-unknown-uefi
  EFI_BIN="$ROOT/target/x86_64-unknown-uefi/debug/boot-uefi.efi"
fi

ESP="$ROOT/target/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$EFI_BIN" "$ESP/EFI/BOOT/BOOTX64.EFI"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
if [[ ! -f "$OVMF" ]]; then
  OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"
fi

NVME_IMG="$ROOT/target/nvme-scratch.img"
truncate -s 8M "$NVME_IMG"
if [[ ! -f "$ROOT/target/dyn-rootfs.tar" ]]; then
  "$ROOT/scripts/build-dyn-rootfs.sh" >/dev/null
fi
dd if="$ROOT/target/dyn-rootfs.tar" of="$NVME_IMG" bs=512 seek=100 conv=notrunc status=none

set +e
qemu-system-x86_64 \
  -machine q35 \
  -smp 2 \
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
