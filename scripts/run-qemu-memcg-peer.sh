#!/usr/bin/env bash
# Two-vCPU independent-domain pressure and post-reap service.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
STALL_RUN="$ROOT/scripts/stall-run.sh"
export RK_REQUIRE_IOMMU=1
scripts/build-usertests.sh
mkdir -p "$ROOT/target"
RUN=$(mktemp -d "$ROOT/target/memcg-peer.XXXXXXXX")
echo "Evidence: $RUN"
rustup run stable cargo build --release -p boot-uefi --features memcg-peer-probe --target x86_64-unknown-uefi --target-dir "$RUN/build"
ESP="$RUN/esp"; mkdir -p "$ESP/EFI/BOOT"
cp "$RUN/build/x86_64-unknown-uefi/release/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"

if [[ -f /usr/share/edk2/x64/OVMF_VARS.4m.fd ]]; then
  OVMF=/usr/share/edk2/x64/OVMF_CODE.4m.fd; VARS_TMPL=/usr/share/edk2/x64/OVMF_VARS.4m.fd
else
  OVMF=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS_TMPL=/usr/share/OVMF/OVMF_VARS_4M.fd
fi

STAGE="$RUN/rootfs"; mkdir -p "$STAGE/bin" "$STAGE/xboot"
cc -O2 -static -DTEST_WEIGHT_ISOLATION crates/usertest/memcg_launch.c -o "$STAGE/bin/memcg_launch"

cc -Wall -Wextra -Werror -O2 -static crates/usertest/memcg_peer.c -o "$STAGE/bin/memcg_peer"

# 64 MiB as 8 little-endian bytes.
Q=$(python3 -c 'print((64<<20).to_bytes(8,"little").hex())')
mkvars() { # name attr
  python3 scripts/ovmf-set-var.py "$VARS_TMPL" "$RUN/$1.fd" RkMemMax \
    5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13 "$2" "$Q"
}
mkvars quota 3

boot() { # n vars
  local n=$1 vars=$2 img="$RUN/nvme$1.img"
  tar --format=ustar -C "$STAGE" -cf "$RUN/rootfs$n.tar" bin xboot
  truncate -s 64M "$img"
  dd if="$RUN/rootfs$n.tar" of="$img" bs=512 seek=100 conv=notrunc status=none
  # Hash the initial media before QEMU can update the disk or variable store.
  (cd "$RUN" && sha256sum esp/EFI/BOOT/BOOTX64.EFI "rootfs$n.tar" "nvme$n.img" "$vars.fd" "$OVMF") > "$RUN/boot$n-inputs.sha256"
  set +e
  # Console-stall kill (180s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
  : > "$RUN/boot$n.log"
  "$STALL_RUN" "${QEMU_STALL_SECS:-180}" "$RUN/boot$n.log" \
  timeout 300 qemu-system-x86_64 -machine q35,kernel-irqchip=split -device intel-iommu,aw-bits=48,intremap=on -nic none -enable-kvm -cpu host -smp 2,cores=2,threads=1 -m 1G \
    -nographic -serial stdio -monitor none \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
    -drive if=pflash,format=raw,file="$RUN/$vars.fd" \
    -drive format=raw,file=fat:rw:"$ESP" \
    -drive file="$img",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
  local rc=$?
  set -e
  grep -aE 'memory quota|memcg|MEMCG-LAUNCH|PANIC' "$RUN/boot$n.log" | sed "s/^/[boot$n] /"
  [[ $rc -eq 33 ]] || { echo "boot $n: QEMU rc=$rc" >&2; tail -30 "$RUN/boot$n.log" >&2; exit 1; }
}
need() { grep -aq "$2" "$RUN/boot$1.log" || { echo "boot $1: missing '$2'" >&2; exit 1; }; }

boot 1 quota
need 1 "victim CPU counters unchanged across peer launch"
need 1 'VT-d unit 0 at 0xfed90000 translating'
need 1 'VT-d unit at 0xfed90000 interrupt remapping on (256 IRTEs, all blocked; compat format blocked)'
if grep -aq 'device interrupts NOT isolated' "$RUN/boot1.log"; then
  echo 'peer pressure: interrupt isolation unavailable' >&2
  exit 1
fi
need 1 'tenant memory quota: Firmware(16384)'; need 1 'memcg launch quota: 16384 frames'
# Validate kernel samples, verified reap and ordered userspace readbacks together.
python3 scripts/check-memcg-pressure.py --require-weights --require-post-reap --require-launch-domains "$RUN/boot1.log"
