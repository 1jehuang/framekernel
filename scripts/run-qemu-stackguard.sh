#!/usr/bin/env bash
# Plain QEMU has no DMAR/IVRS: the kernel fails closed by default, so this
# dev/bench run opts out explicitly (DMA untranslated, NOT an isolation run).
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
# Kernel stack guard acceptance: test builds overflow the depth-0 syscall
# stack (stack-guard-test) and the BSP boot stack (stack-guard-test-boot) on
# purpose. Each passes only if the unmapped guard page turns the overflow into
# a #DF on IST1 (QEMU exit 0x10) instead of silently corrupting memory.
# FEATURES="stack-guard-test" limits the run to one variant.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# The kernel embeds the usertest ELFs; build them like run-qemu.sh does.
"$ROOT/scripts/build-usertests.sh"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"

fail=0
for feature in ${FEATURES:-stack-guard-test stack-guard-test-boot}; do
  TARGET_DIR="$ROOT/target/stackguard"
  rustup run stable cargo build -p boot-uefi --target x86_64-unknown-uefi \
    --features "$feature" --target-dir "$TARGET_DIR"
  ESP="$TARGET_DIR/esp-$feature"
  mkdir -p "$ESP/EFI/BOOT"
  cp "$TARGET_DIR/x86_64-unknown-uefi/debug/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"
  LOG="$TARGET_DIR/serial-$feature.log"
  NVME_IMG="$TARGET_DIR/nvme-scratch.img"
  truncate -s 8M "$NVME_IMG"

  set +e
  # Console-stall kill (90s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
  : > "$LOG"
  "$STALL_RUN" "${QEMU_STALL_SECS:-90}" "$LOG" \
  timeout 120 qemu-system-x86_64 -machine q35 -smp 2 -m 256M -nographic \
    -serial stdio -monitor none \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
    -drive format=raw,file=fat:rw:"$ESP" \
    -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
    -device nvme,serial=rustkernel,drive=nvm \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
  rc=$?
  set -e
  grep -a "stack-guard\|stack guards\|FATAL" "$LOG" || true
  if [[ "$rc" -eq 33 ]] && bash "$ROOT/scripts/check-stackguard-receipt.sh" "$feature" "$LOG"; then
    echo "stack guard acceptance [$feature]: PASS"
  else
    echo "stack guard acceptance [$feature]: FAIL (qemu rc=$rc, serial: $LOG)" >&2
    fail=1
  fi
done
exit "$fail"
