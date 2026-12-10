#!/usr/bin/env bash
# Worker lifecycle acceptance in local QEMU (crates/usertest/worker_lifecycle.c):
# a tenant workspace driven by the host's real bash, git and rg plus a
# long-lived bash stdio worker, through freeze -> fork (2 thaws) -> rollback
# -> destroy, repeated, with output and steady-state leak assertions.
# Zero-leak asserts (MemFree after drop_caches, stray zombies) are hard;
# LIFECYCLE_STRICT=0 reports them without failing (bisecting only).
# Local QEMU only. Not AWS, not python/node, not network.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
export CARGO_TARGET_DIR="${LIFECYCLE_TARGET:-$ROOT/target/lifecycle}"
if [[ -z ${LIFECYCLE_EFI:-} ]]; then
  RK_REQUIRE_IOMMU=0 rustup run stable cargo build -q --release --features xboot-principal \
    -p boot-uefi --target x86_64-unknown-uefi
  LIFECYCLE_EFI="$CARGO_TARGET_DIR/x86_64-unknown-uefi/release/boot-uefi.efi"
fi
mkdir -p "$ROOT/target"
D=$(mktemp -d "$ROOT/target/worker-lifecycle.XXXXXXXX")
echo "worker-lifecycle evidence: $D"
mkdir -p "$D/esp/EFI/BOOT" "$D/root/"{bin,workspace,usr/lib,lib64}
cp "$LIFECYCLE_EFI" "$D/esp/EFI/BOOT/BOOTX64.EFI"
cflags=()
[[ ${LIFECYCLE_STRICT:-1} == 0 ]] || cflags=(-DSTRICT_LEAKS)
cc "${cflags[@]}" -Wall -Wextra -Werror -O2 -static crates/usertest/worker_lifecycle.c -o "$D/root/bin/snap_xboot"
for t in bash git rg wc sort rm; do
  bin=$(command -v "$t")
  cp -L "$bin" "$D/root/bin/$t"
  deps=$(ldd "$bin" || true)
  [[ $deps != *"not found"* ]] || { echo "$deps" >&2; exit 1; }
  while read -r lib; do cp -L "$lib" "$D/root/usr/lib/"; done < <(awk '$2 == "=>" && $3 ~ /^\// {print $3}' <<<"$deps")
done
cp -L /lib64/ld-linux-x86-64.so.2 "$D/root/lib64/"
tar --format=ustar -C "$D/root" -cf "$D/root.tar" bin workspace usr lib64
python3 scripts/rk-tar-index.py "$D/root.tar" >/dev/null
truncate -s $(( $(stat -c %s "$D/root.tar") + 64*1024*1024 )) "$D/nvme.img"
dd if="$D/root.tar" of="$D/nvme.img" bs=512 seek=100 conv=notrunc status=none
code=/usr/share/edk2/x64/OVMF_CODE.4m.fd
[[ -f $code ]] || code=/usr/share/ovmf/x64/OVMF_CODE.4m.fd
source scripts/qemu-cpu-args.sh
have_kvm=0
[[ ! -w /dev/kvm ]] || have_kvm=1
select_qemu_cpu_args "$have_kvm"
rc=0
scripts/stall-run.sh 120 "$D/serial.log" timeout 600 qemu-system-x86_64 -machine q35 "${CPU_ARGS[@]}" \
  -smp "${SMP:-2}" -m "${MEM:-2G}" -nic none -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$code" \
  -drive format=raw,file=fat:rw:"$D/esp" -drive file="$D/nvme.img",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot >/dev/null || rc=$?
[[ $rc == 33 ]] || { tail -40 "$D/serial.log"; echo "worker-lifecycle: QEMU rc=$rc" >&2; exit 1; }
strict=()
[[ ${LIFECYCLE_STRICT:-1} == 0 ]] || strict=(--strict)
python3 scripts/check-worker-lifecycle.py "${strict[@]}" "$D/serial.log"
