#!/usr/bin/env bash
# M6 hybrid boot acceptance: build ONE BIOS_LAYOUT=hybrid disk image and boot it
# twice, under SeaBIOS (legacy pMBR -> GRUB -> multiboot2 boot-bios) and under
# OVMF (UEFI ESP -> BOOTX64.EFI). Both must reach the isa-debug-exit pass code.
set -euo pipefail
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
# Plain QEMU has no DMAR/IVRS: the kernel fails closed by default, so this
# dev/bench run opts out explicitly (DMA untranslated, NOT an isolation run).
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
"$ROOT/scripts/build-usertests.sh"
BIOS_LAYOUT=hybrid BIOS_IMG_SIZE="${BIOS_IMG_SIZE:-256M}" "$ROOT/scripts/build-bios-img.sh"
IMG="$ROOT/target/rust-kernel-bios.img"
NVME_IMG="$ROOT/target/nvme-scratch.img"
truncate -s 8M "$NVME_IMG"
[[ -f "$ROOT/target/dyn-rootfs.tar" ]] || "$ROOT/scripts/build-dyn-rootfs.sh" >/dev/null
dd if="$ROOT/target/dyn-rootfs.tar" of="$NVME_IMG" bs=512 seek=100 conv=notrunc status=none
OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"
boot() {
  local mode="$1"; shift
  local log="$ROOT/target/qemu-hybrid-$mode.log"
  set +e
  # Console-stall kill (300s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
  : > "$log"
  "$STALL_RUN" "${QEMU_STALL_SECS:-300}" "$log" \
  timeout 600 qemu-system-x86_64 -machine q35 -smp 2 -m 256M -nographic -serial stdio -monitor none \
    "$@" -drive file="$IMG",format=raw,if=ide,snapshot=on \
    -drive file="$NVME_IMG",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
  local rc=$?
  set -e
  # KPTI must be live and its allowlist selftest must pass on both boot paths
  # (BIOS takes the ELF linker-script section path, UEFI the PE header path).
  if [[ $rc -ne 33 ]] || ! grep -aq "self-tests passed" "$log" \
     || { [[ -z "${RK_NO_KPTI:-}" ]] && ! grep -aq "KPTI selftest ok" "$log"; }; then
    echo "FAIL: hybrid image $mode boot rc=$rc (log $log)" >&2; tail -n 20 "$log" >&2; exit 1
  fi
  echo "PASS: hybrid image boots under $mode ($(grep -ac '\[rust-kernel\]' "$log") kernel lines)"
}
boot bios
boot uefi -drive if=pflash,format=raw,readonly=on,file="$OVMF"
echo "PASS: one hybrid GPT image boots under both legacy BIOS and UEFI"
