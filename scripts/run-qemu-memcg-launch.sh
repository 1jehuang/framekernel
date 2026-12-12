#!/usr/bin/env bash
# P1 memcg launch wiring: the control-plane tenant memory quota comes from the
# firmware variable RkMemMax (8-byte LE bytes, NV+BS only), is applied before
# any Ring 3 code runs, and the tenant cannot lift it via memory.max.
#   boot 1  RkMemMax=64 MiB (BS)   quota applied; child touching 256 MiB is SIGKILLed
#   boot 2  RkMemMax=64 MiB (BS+RT) refused before handoff
#   boot 3  short quota refused before handoff
#   boot 4  absent optional variable: child completes
set -euo pipefail
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
RUN="${MEMCG_RUN_DIR:-$ROOT/target/memcg-launch}"
rm -rf "$RUN"; mkdir -p "$RUN"

"$ROOT/scripts/build-usertests.sh" >/dev/null
rustup run stable cargo build --release -p boot-uefi --target x86_64-unknown-uefi
ESP="$RUN/esp"; mkdir -p "$ESP/EFI/BOOT"
cp target/x86_64-unknown-uefi/release/boot-uefi.efi "$ESP/EFI/BOOT/BOOTX64.EFI"

if [[ -f /usr/share/edk2/x64/OVMF_VARS.4m.fd ]]; then
  OVMF=/usr/share/edk2/x64/OVMF_CODE.4m.fd; VARS_TMPL=/usr/share/edk2/x64/OVMF_VARS.4m.fd
else
  OVMF=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS_TMPL=/usr/share/OVMF/OVMF_VARS_4M.fd
fi

STAGE="$RUN/rootfs"; mkdir -p "$STAGE/bin" "$STAGE/xboot"
cc -O2 -static crates/usertest/memcg_launch.c -o "$STAGE/bin/memcg_launch"

# 64 MiB as 8 little-endian bytes.
Q=$(python3 -c 'print((64<<20).to_bytes(8,"little").hex())')
mkvars() { # name attr
  python3 scripts/ovmf-set-var.py "$VARS_TMPL" "$RUN/$1.fd" RkMemMax \
    5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13 "$2" "${3:-$Q}"
}
mkvars quota 3; mkvars quotaRT 7; mkvars short 3 01020304
cp "$VARS_TMPL" "$RUN/absent.fd"

boot() { # n vars
  local n=$1 vars=$2 img="$RUN/nvme$1.img"
  tar --format=ustar -C "$STAGE" -cf "$RUN/rootfs$n.tar" bin xboot
  truncate -s 64M "$img"
  dd if="$RUN/rootfs$n.tar" of="$img" bs=512 seek=100 conv=notrunc status=none
  set +e
  # Console-stall kill (180s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
  : > "$RUN/boot$n.log"
  "$STALL_RUN" "${QEMU_STALL_SECS:-180}" "$RUN/boot$n.log" \
  timeout 300 qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp 2 -m 1G \
    -nographic -serial stdio -monitor none \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
    -drive if=pflash,format=raw,file="$RUN/$vars.fd" \
    -drive format=raw,file=fat:rw:"$ESP" \
    -drive file="$img",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
  local rc=$?
  set -e
  grep -aE 'UEFI handoff failed|memory quota|memcg|MEMCG-LAUNCH|PANIC' "$RUN/boot$n.log" | sed "s/^/[boot$n] /"
  [[ $rc -eq ${3:-33} ]] || { echo "boot $n: QEMU rc=$rc" >&2; tail -30 "$RUN/boot$n.log" >&2; exit 1; }
}
need() { grep -aq "$2" "$RUN/boot$1.log" || { echo "boot $1: missing '$2'" >&2; exit 1; }; }

boot 1 quota
need 1 'tenant memory quota: Firmware(16384)'; need 1 'memcg launch quota: 16384 frames'
need 1 'MEMCG-LAUNCH-KILLED'; need 1 'charge_limit=16384'
need 1 'MEMCG-LAUNCH-REUSED 32 MiB after reap, peer mapping intact'
touch "$STAGE/xboot/expect_unlimited"
boot 2 quotaRT 35
need 2 'UEFI handoff failed: RkMemMax has RUNTIME_ACCESS'
boot 3 short 35
need 3 'UEFI handoff failed: RkMemMax is not 8 bytes'
if grep -aqE 'tenant memory quota:|MEMCG-LAUNCH' "$RUN/boot"{2,3}.log; then
  echo 'rejected quota reached kernel launch' >&2; exit 1
fi
boot 4 absent
need 4 'tenant memory quota: None'; need 4 'MEMCG-LAUNCH-UNLIMITED'
echo "memcg-launch: PASS"
