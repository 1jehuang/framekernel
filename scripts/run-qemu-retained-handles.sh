#!/usr/bin/env bash
# Hermetic source selection. Single local vCPU, no NIC, no paid hardware.
set -euo pipefail
cd "$(dirname "$0")/.."
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
mkdir -p target
D=$(mktemp -d "$PWD/target/retained-handles.XXXXXXXX")
echo "retained handles evidence: $D"
printf '%s\n' "$rev" > "$D/revision"
mkdir -p "$D/src" "$D/root/bin" "$D/esp/EFI/BOOT"
git archive "$rev" | tar -xf - -C "$D/src"
cd "$D/src"
scripts/build-usertests.sh
export CARGO_TARGET_DIR="$D/build"
RK_REQUIRE_IOMMU=0 rustup run stable cargo build --release --features retained-probe -p boot-uefi --target x86_64-unknown-uefi
cp "$D/build/x86_64-unknown-uefi/release/boot-uefi.efi" "$D/esp/EFI/BOOT/BOOTX64.EFI"
cc -O2 -static -Wall -Wextra -Werror crates/usertest/retained_handles.c -o "$D/root/bin/snap_xboot"
tar --format=ustar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$D/root" -cf "$D/root.tar" bin
truncate -s 64M "$D/nvme.img"
dd if="$D/root.tar" of="$D/nvme.img" bs=512 seek=100 conv=notrunc status=none
code=/usr/share/edk2/x64/OVMF_CODE.4m.fd; vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
if [[ ! -f $code ]]; then code=/usr/share/OVMF/OVMF_CODE_4M.fd; vars=/usr/share/OVMF/OVMF_VARS_4M.fd; fi
cp "$vars" "$D/vars.fd"
sha256sum "$D/root.tar" "$D/esp/EFI/BOOT/BOOTX64.EFI" "$code" "$vars" > "$D/inputs.sha256"
rc=0
timeout -k 5 180 qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp 1 -m 2G -nic none -nographic -serial stdio -monitor none -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$D/vars.fd" -drive format=raw,file=fat:rw:"$D/esp" -drive file="$D/nvme.img",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot > "$D/serial.log" 2>&1 || rc=$?
[[ $rc == 33 ]] || { tail -40 "$D/serial.log"; exit 1; }
python3 scripts/check-retained-handles.py "$D/serial.log" | tee "$D/deltas.csv"
