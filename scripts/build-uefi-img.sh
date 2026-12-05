#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

RUSTFLAGS="-C target-cpu=x86-64-v3" rustup run stable cargo build --release -p boot-uefi --target x86_64-unknown-uefi ${UEFI_FEATURES:+--features "$UEFI_FEATURES"}

IMG="$ROOT/target/rust-kernel-uefi.img"
EFI="$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi"

# Create a 64 MiB GPT disk with a single FAT32 EFI System Partition (suitable for AWS EBS/AMI UEFI import).
truncate -s 64M "$IMG"
sfdisk --quiet "$IMG" <<'EOF'
label: gpt
start=2048, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="EFI System"
EOF

# Format the partition starting at 1 MiB (offset 1048576 bytes = 2048 * 512) using mformat/mcopy (no root required).
OFFSET=$((2048 * 512))
mformat -i "${IMG}@@${OFFSET}" -F ::
mmd -i "${IMG}@@${OFFSET}" ::/EFI ::/EFI/BOOT
mcopy -i "${IMG}@@${OFFSET}" "$EFI" ::/EFI/BOOT/BOOTX64.EFI

echo "Built UEFI GPT disk image: $IMG ($(du -h "$IMG" | cut -f1))"
