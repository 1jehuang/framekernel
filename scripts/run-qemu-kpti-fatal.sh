#!/usr/bin/env bash
# Plain QEMU has no DMAR/IVRS: opt out of the IOMMU requirement (dev run).
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
# KPTI Ring 0 fatal acceptance (debug test build, feature kpti-fatal-test):
# the KPTI boot selftest executes ud2 in Ring 0 under a bit-11 tagged user
# (shadow) CR3. Passes only if the entry stub diverts to rk_kpti_ring0_fatal,
# which prints the FATAL line and panics (QEMU exit 0x11 -> rc 35). A triple
# fault resets, which -no-reboot turns into rc 0: that is a FAIL.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
"$ROOT/scripts/build-usertests.sh"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[[ -f "$OVMF" ]] || OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"

TARGET_DIR="$ROOT/target/kptifatal"
rustup run stable cargo build -p boot-uefi --target x86_64-unknown-uefi \
  --features kpti-fatal-test --target-dir "$TARGET_DIR"
ESP="$TARGET_DIR/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$TARGET_DIR/x86_64-unknown-uefi/debug/boot-uefi.efi" "$ESP/EFI/BOOT/BOOTX64.EFI"
LOG="$TARGET_DIR/serial.log"
NVME_IMG="$TARGET_DIR/nvme-scratch.img"
truncate -s 8M "$NVME_IMG"

fail=0
# Both PCID on and off: bit 11 is a PCID bit or an MMU-ignored tag.
if [[ "${QEMU_KVM:-1}" != 0 && -w /dev/kvm ]]; then ACCEL=(-accel kvm); M=host; else ACCEL=(); M=max; fi
for cpu in ${CPUS:-$M $M,-pcid}; do
  set +e
  # Console-stall kill (90s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
  : > "$LOG.$cpu"
  "$STALL_RUN" "${QEMU_STALL_SECS:-90}" "$LOG.$cpu" \
  timeout 120 qemu-system-x86_64 -machine q35 -smp 2 -m 256M -nographic \
    "${ACCEL[@]}" -cpu "$cpu" \
    -serial stdio -monitor none \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
    -drive format=raw,file=fat:rw:"$ESP" \
    -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
    -device nvme,serial=rustkernel,drive=nvm \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
  rc=$?
  set -e
  grep -a "kpti-fatal-test\|FATAL\|PANIC" "$LOG.$cpu" || true
  if [[ "$rc" -eq 35 ]] && grep -aq "FATAL: Ring 0 entry under KPTI user CR3" "$LOG.$cpu" \
     && grep -aq "PANIC: panicked at" "$LOG.$cpu" \
     && grep -aq "^Ring 0 exception under a KPTI user CR3" "$LOG.$cpu"; then
    echo "kpti ring0 fatal acceptance [cpu=$cpu]: PASS"
  else
    echo "kpti ring0 fatal acceptance [cpu=$cpu]: FAIL (qemu rc=$rc, serial: $LOG.$cpu)" >&2
    fail=1
  fi
done
exit "$fail"
