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
RUSTFLAGS="${BIOS_RUSTFLAGS:-} -C relocation-model=pic -C link-arg=-T$ROOT/crates/boot-bios/linker.ld -C link-arg=--pie -C link-arg=--apply-dynamic-relocs -C link-arg=--no-dynamic-linker" \
  CARGO_TARGET_DIR="$ROOT/target/bios" \
  rustup run stable cargo build "${CARGO_ARGS[@]}" -p boot-bios --target x86_64-unknown-none ${BIOS_FEATURES:+--features "$BIOS_FEATURES"}
ELF="$ROOT/target/bios/x86_64-unknown-none/$PROFILE_DIR/boot-bios"
# The kernel is a static-pie (it relocates itself into the kernel half), but
# GRUB's multiboot2 loader only accepts ET_EXEC: it is loaded at its link
# address either way, so mark it ET_EXEC (e_type at offset 16).
# GRUB also refuses any SHT_RELA/SHT_REL section ("ELF files with relocs");
# the kernel applies .rela.dyn itself, so retype it SHT_PROGBITS.
python3 - "$ELF" <<'ELFFIX'
import struct, sys
p = sys.argv[1]
with open(p, "r+b") as f:
    b = bytearray(f.read())
    struct.pack_into("<H", b, 16, 2)  # ET_EXEC
    shoff, = struct.unpack_from("<Q", b, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", b, 0x3A)
    for i in range(shnum):
        o = shoff + i * shentsize + 4
        if struct.unpack_from("<I", b, o)[0] in (4, 9):
            struct.pack_into("<I", b, o, 1)
    f.seek(0); f.write(b)
ELFFIX

# Proof CI needs the exact post-fixup ELF that mcopy would put on disk.
if [[ "${BIOS_ELF_ONLY:-0}" == 1 ]]; then
  printf 'Built Multiboot2 ELF: %s\n' "$ELF"
  exit 0
fi

GRUB_DIR=/usr/lib/grub/i386-pc
WORK="$ROOT/target/bios-img"
mkdir -p "$WORK"
# BIOS_LAYOUT=mbr (default) or gpt (the stock Amazon Linux 2 legacy-BIOS AMI
# layout, read from its snapshot block 0/2: protective MBR with CHS 0xFFFFFF and
# size = disk-1 capped at 0xFFFFFFFF, no active flag, no bios_grub partition,
# core.img raw at LBA 2048 in the gap, single partition from LBA 4096).
# BIOS_LAYOUT=hybrid (M6): the gpt layout, but partition 1 is an EFI System
# Partition that also holds /EFI/BOOT/BOOTX64.EFI, so ONE image boots under
# legacy BIOS (pMBR boot.img -> core.img -> multiboot2 kernel.elf) and UEFI.
LAYOUT="${BIOS_LAYOUT:-mbr}"
# Image size must equal the EBS volume size so the pMBR size field and the
# backup GPT header match the real disk (aws-metal-boot-test.sh ROOT_GIB).
IMG_SIZE="${BIOS_IMG_SIZE:-${ROOT_GIB:-1}G}"
if [[ "$LAYOUT" == gpt || "$LAYOUT" == hybrid ]]; then KPART="hd0,gpt1"; PARTMOD=part_gpt; else KPART="hd0,msdos1"; PARTMOD=part_msdos; fi
# AWS .metal EC2 serial console is a PCI MMIO 16550A (BAR 0xa1f00000), not COM1.
# GRUB config: configure it first, then COM1 last so the plain "serial" terminal is COM1.
# Kernel cmdline. rk.uart=mmio,0xADDR enables the earliest MMIO console marker
# (set by aws-metal-boot-test.sh; empty for QEMU where that address is unmapped).
BIOS_KERNEL_CMDLINE="${BIOS_KERNEL_CMDLINE:-}"
# GRUB's own MMIO console follows the same rk.uart=mmio,0xADDR override (e.g. the
# c7i.metal PCI 16550 at 0xa1f00000). Without one GRUB uses COM1 only and the
# kernel finds its console via ACPI SPCR / PCI class 0x0700 (hal::serial).
GRUB_MMIO=$(sed -nE 's/.*rk\.uart=mmio,0x([0-9a-fA-F]+).*/\1/p' <<<"$BIOS_KERNEL_CMDLINE")
if [[ -n "$GRUB_MMIO" ]]; then
  GRUB_SERIAL_MMIO="serial --port=mmio,$GRUB_MMIO --speed=115200"
  GRUB_TERM_MMIO="terminal_output --append serial_mmio,$GRUB_MMIO"
else
  GRUB_SERIAL_MMIO="# no MMIO console override"; GRUB_TERM_MMIO="# (COM1 only)"
fi
cat > "$WORK/grub-embed.cfg" <<CFG
echo "[grub] core.img running (console)"
$GRUB_SERIAL_MMIO
serial --unit=0 --speed=115200
terminal_input serial console
terminal_output serial console
$GRUB_TERM_MMIO
echo "[grub] serial consoles: com0${GRUB_MMIO:+ + mmio,$GRUB_MMIO}"
set timeout=0
echo "[grub] loading rust-kernel multiboot2 from $KPART"
multiboot2 ($KPART)/kernel.elf $BIOS_KERNEL_CMDLINE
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
truncate -s "$IMG_SIZE" "$IMG"
if [[ "$LAYOUT" == gpt || "$LAYOUT" == hybrid ]]; then
  CORE_LBA=2048
  PTYPE=0700; [[ "$LAYOUT" == hybrid ]] && PTYPE=EF00
  sgdisk -n 1:4096:0 -t 1:$PTYPE -c 1:kernel "$IMG" >/dev/null
  # Protective MBR exactly like stock AL2: CHS start 0/0/2, end 0xFFFFFF,
  # size = min(disk sectors - 1, 0xFFFFFFFF).
  python3 - "$IMG" <<'PMBR'
import os, struct, sys
p = sys.argv[1]; n = os.path.getsize(p) // 512
with open(p, "r+b") as f:
    f.seek(0x1BE)
    f.write(bytes([0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF]) + struct.pack("<II", 1, min(n - 1, 0xFFFFFFFF)))
PMBR
  OFFSET=$((4096 * 512))
else
  CORE_LBA=1
  # Kernel FAT partition is 64 MiB; the rest of the disk stays unallocated.
  sfdisk --quiet "$IMG" <<'P'
label: dos
start=2048, size=131072, type=c, bootable
P
  OFFSET=$((2048 * 512))
fi
mformat -i "${IMG}@@${OFFSET}" -F ::
mcopy -i "${IMG}@@${OFFSET}" "$ELF" ::/kernel.elf
if [[ "$LAYOUT" == hybrid ]]; then
  EFI_PROFILE=debug; EFI_ARGS=()
  if [[ "${RELEASE:-0}" == "1" ]]; then EFI_PROFILE=release; EFI_ARGS+=(--release); fi
  rustup run stable cargo build "${EFI_ARGS[@]}" -p boot-uefi --target x86_64-unknown-uefi
  mmd -i "${IMG}@@${OFFSET}" ::/EFI ::/EFI/BOOT
  mcopy -i "${IMG}@@${OFFSET}" "$ROOT/target/x86_64-unknown-uefi/$EFI_PROFILE/boot-uefi.efi" ::/EFI/BOOT/BOOTX64.EFI
fi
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
python3 "$ROOT/scripts/check-bios-img.py" "$IMG" "$LAYOUT"
