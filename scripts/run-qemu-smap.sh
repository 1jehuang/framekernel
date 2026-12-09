#!/usr/bin/env bash
# Run in a clean checkout. Test feature discovery and enforcement, not just CPUID.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p target
logs=$(mktemp -d "$PWD/target/smap.XXXXXXXX")
echo "SMAP guest logs: $logs"
export QEMU_KVM=0 QEMU_EXTRA_ARGS='' IOMMU=1 RK_REQUIRE_IOMMU=1 SMP=2
for mode in on off smap-only; do
  case $mode in
    on) export QEMU_CPU=max,+smep,+smap; expected='on, stray user read faulted' ;;
    off) export QEMU_CPU=max,+smep,-smap; expected=unsupported ;;
    smap-only) export QEMU_CPU=max,-smep,+smap; expected='on, stray user read faulted' ;;
  esac
  if [[ $mode == on ]]; then
    bash scripts/run-qemu.sh | tee "$logs/$mode.serial"
  else
    # run-qemu.sh rebuilds generated fixtures. Boot its staged EFI directly:
    # comparing two independently rebuilt binaries is not a CPU-feature test.
    ovmf=/usr/share/edk2/x64/OVMF_CODE.4m.fd
    [[ -f $ovmf ]] || ovmf=/usr/share/ovmf/x64/OVMF_CODE.4m.fd
    set +e
    timeout 180 qemu-system-x86_64 -machine q35 -accel tcg -cpu "$QEMU_CPU" \
      -smp 2 -m "${MEM:-256M}" -nographic -serial stdio -monitor none \
      -drive "if=pflash,format=raw,readonly=on,file=$ovmf" \
      -drive "format=raw,file=fat:rw:$PWD/target/esp" -device intel-iommu,aw-bits=48 \
      -drive "file=$PWD/target/nvme-scratch.img,format=raw,if=none,id=nvm" \
      -device nvme,serial=rustkernel,drive=nvm -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
      -no-reboot | tee "$logs/$mode.serial"
    status=("${PIPESTATUS[@]}")
    set -e
    [[ ${status[1]} == 0 ]] && [[ ${status[0]} == 33 ]] || exit 1
  fi
  python3 - "$logs/$mode.serial" "$expected" <<'PY'
from pathlib import Path
import sys
lines = Path(sys.argv[1]).read_bytes().splitlines()
prefix = b'[rust-kernel] P0 usercopy regression:'
want = prefix + b' RO/supervisor rejection + RW copy + cross-page EFAULT passed; smap=' + sys.argv[2].encode()
if [line for line in lines if line.startswith(prefix)] != [want]:
    sys.exit('FAIL: missing, conflicting or incorrect runtime SMAP result')
fix = b'[rust-kernel] P0 usercopy fault fixup:'
if [line for line in lines if line.startswith(fix)] != [fix + b' protected/absent/partial-copy EFAULT passed']:
    sys.exit('FAIL: expected one completed usercopy fault-fixup test')
PY
  sha256sum target/esp/EFI/BOOT/BOOTX64.EFI | cut -d' ' -f1 > "$logs/$mode.sha256"
done
cmp "$logs/on.sha256" "$logs/off.sha256"
cmp "$logs/on.sha256" "$logs/smap-only.sha256"
echo 'PASS: same EFI enforced SMAP when exposed and passed usercopy without it when hidden'
