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
# BIOS_LAYOUT=mbr (default) or gpt (protective MBR + bios_grub partition,
# the layout Amazon Linux legacy-BIOS AMIs use).
LAYOUT="${BIOS_LAYOUT:-mbr}"
if [[ "$LAYOUT" == gpt ]]; then KPART="hd0,gpt2"; PARTMOD=part_gpt; else KPART="hd0,msdos1"; PARTMOD=part_msdos; fi
cat > "$WORK/grub-embed.cfg" <<CFG
echo "[grub] core.img running (console)"
serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console
set timeout=0
echo "[grub] loading rust-kernel multiboot2 from $KPART"
multiboot2 ($KPART)/kernel.elf
boot
echo "[grub] boot failed, powering off"
halt
CFG
grub-mkimage -O i386-pc -o "$WORK/core.img" -c "$WORK/grub-embed.cfg" -p "($KPART)/boot/grub" \
  biosdisk $PARTMOD fat multiboot2 serial terminal echo boot halt
CORE_SECTORS=$(( ($(stat -c %s "$WORK/core.img") + 511) / 512 ))
if (( CORE_SECTORS > 2047 )); then echo "core.img too large" >&2; exit 1; fi

IMG="$ROOT/target/rust-kernel-bios.img"
rm -f "$IMG"
truncate -s 64M "$IMG"
if [[ "$LAYOUT" == gpt ]]; then
  CORE_LBA=2048
  sgdisk -n 1:2048:4095 -t 1:EF02 -c 1:bios_grub -n 2:4096:0 -t 2:0700 -c 2:kernel "$IMG" >/dev/null
  OFFSET=$((4096 * 512))
else
  CORE_LBA=1
  sfdisk --quiet "$IMG" <<'P'
label: dos
start=2048, type=c, bootable
P
  OFFSET=$((2048 * 512))
fi
mformat -i "${IMG}@@${OFFSET}" -F ::
mcopy -i "${IMG}@@${OFFSET}" "$ELF" ::/kernel.elf
# MBR boot code (keep the partition table at 0x1B8..0x1FF intact).
dd if="$GRUB_DIR/boot.img" of="$IMG" bs=440 count=1 conv=notrunc status=none
# Patch boot.img's core.img LBA (offset 0x5C) and diskboot's blocklist start
# (offset 0x1F4) so the image works wherever core.img lives.
python3 - "$IMG" "$WORK/core.img" "$CORE_LBA" <<'PY'
import struct, sys
img, core, lba = sys.argv[1], sys.argv[2], int(sys.argv[3])
c = bytearray(open(core, "rb").read())
c[0x1F4:0x1FC] = struct.pack("<Q", lba + 1)
with open(img, "r+b") as f:
    f.seek(0x5C); f.write(struct.pack("<Q", lba))
    # Match grub-install/grub-bios-setup: NOP the floppy drive-check jump.
    f.seek(0x66); f.write(b"\x90\x90")
    f.seek(lba * 512); f.write(c)
PY
echo "Built legacy BIOS ($LAYOUT) disk image: $IMG (kernel $(du -h "$ELF" | cut -f1))"
