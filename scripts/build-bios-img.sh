#!/usr/bin/env bash
# Build a legacy-BIOS (MBR) bootable disk: GRUB i386-pc boot.img + core.img
# (embedded config, serial console) in the post-MBR gap, and a FAT32 partition
# holding the Multiboot2 kernel ELF `boot-bios`. No root required.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PROFILE_DIR=debug
CARGO_ARGS=()
if [[ "${RELEASE:-0}" == "1" ]]; then PROFILE_DIR=release; CARGO_ARGS+=(--release); fi
# x86_64-unknown-none is a cross target, so build with rustup's cargo (same as UEFI).
RUSTFLAGS="${BIOS_RUSTFLAGS:-} -C relocation-model=static -C link-arg=-T$ROOT/crates/boot-bios/linker.ld -C link-arg=--no-pie" \
  CARGO_TARGET_DIR="$ROOT/target/bios" \
  rustup run stable cargo build "${CARGO_ARGS[@]}" -p boot-bios --target x86_64-unknown-none ${BIOS_FEATURES:+--features "$BIOS_FEATURES"}
ELF="$ROOT/target/bios/x86_64-unknown-none/$PROFILE_DIR/boot-bios"

GRUB_DIR=/usr/lib/grub/i386-pc
WORK="$ROOT/target/bios-img"
mkdir -p "$WORK"
cat > "$WORK/grub-embed.cfg" <<'CFG'
serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console
set timeout=0
echo "[grub] loading rust-kernel multiboot2"
multiboot2 (hd0,msdos1)/kernel.elf
boot
echo "[grub] boot failed, powering off"
halt
CFG
grub-mkimage -O i386-pc -o "$WORK/core.img" -c "$WORK/grub-embed.cfg" -p "(hd0,msdos1)/boot/grub" \
  biosdisk part_msdos fat multiboot2 serial terminal echo boot halt
CORE_SECTORS=$(( ($(stat -c %s "$WORK/core.img") + 511) / 512 ))
if (( CORE_SECTORS > 2047 )); then echo "core.img too large" >&2; exit 1; fi

IMG="$ROOT/target/rust-kernel-bios.img"
rm -f "$IMG"
truncate -s 64M "$IMG"
sfdisk --quiet "$IMG" <<'P'
label: dos
start=2048, type=c, bootable
P
OFFSET=$((2048 * 512))
mformat -i "${IMG}@@${OFFSET}" -F ::
mcopy -i "${IMG}@@${OFFSET}" "$ELF" ::/kernel.elf
# MBR: boot.img code (keep the partition table at 0x1BE..0x1FF intact).
dd if="$GRUB_DIR/boot.img" of="$IMG" bs=440 count=1 conv=notrunc status=none
# boot.img default kernel sector = 1, which is where core.img goes.
dd if="$WORK/core.img" of="$IMG" bs=512 seek=1 conv=notrunc status=none
echo "Built legacy BIOS MBR disk image: $IMG (kernel $(du -h "$ELF" | cut -f1))"
