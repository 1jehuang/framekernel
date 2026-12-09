#!/usr/bin/env bash
# Run one bounded local snapshot guest, optionally using an existing xboot EFI.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -z ${QUOTA_EFI:-} ]]; then
  scripts/build-usertests.sh
  RK_REQUIRE_IOMMU=0 rustup run stable cargo build --release --features xboot-principal -p boot-uefi --target x86_64-unknown-uefi
  QUOTA_EFI="${CARGO_TARGET_DIR:-target}/x86_64-unknown-uefi/release/boot-uefi.efi"
fi
mkdir -p target
D=$(mktemp -d "$PWD/target/exit-workspace-quota.XXXXXXXX")
echo "exit-workspace-quota evidence: $D"
mkdir -p "$D/esp/EFI/BOOT" "$D/root/bin"
cp "$QUOTA_EFI" "$D/esp/EFI/BOOT/BOOTX64.EFI"
# Reuse the kernel's single-program snapshot acceptance entry point.
cc -Wall -Wextra -Werror -O2 -static crates/usertest/exit_workspace_quota.c -o "$D/root/bin/snap_xboot"
tar --format=ustar -C "$D/root" -cf "$D/root.tar" bin
truncate -s 64M "$D/nvme.img"
dd if="$D/root.tar" of="$D/nvme.img" bs=512 seek=100 conv=notrunc status=none
if [[ -f /usr/share/edk2/x64/OVMF_CODE.4m.fd ]]; then
  code=/usr/share/edk2/x64/OVMF_CODE.4m.fd; vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
else
  code=/usr/share/OVMF/OVMF_CODE_4M.fd; vars=/usr/share/OVMF/OVMF_VARS_4M.fd
fi
cp "$vars" "$D/vars.fd"
sha256sum "$D/esp/EFI/BOOT/BOOTX64.EFI" "$D/root.tar" "$code" "$vars" > "$D/inputs.sha256"
rc=0
scripts/stall-run.sh 90 "$D/serial.log" timeout 240 qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp 1 -m 2G -nic none -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$D/vars.fd" \
  -drive format=raw,file=fat:rw:"$D/esp" -drive file="$D/nvme.img",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot || rc=$?
[[ $rc == 33 ]] || { tail -40 "$D/serial.log"; exit 1; }
python3 scripts/check-exit-quota.py "$D/serial.log"
