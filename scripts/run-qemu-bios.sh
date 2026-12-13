#!/usr/bin/env bash
# Boot the legacy-BIOS (GRUB MBR + Multiboot2) image under SeaBIOS with the
# same NVMe scratch disk and isa-debug-exit contract as run-qemu.sh.
set -euo pipefail
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
# Only the plain development run opts out. Never let a caller's inherited
# opt-out silently weaken a requested translation test.
IOMMU_ARGS=()
case ${IOMMU:-0} in
  0) export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}" ;;
  1) export RK_REQUIRE_IOMMU=1; IOMMU_ARGS=(-device intel-iommu,aw-bits=48) ;;
  amd) export RK_REQUIRE_IOMMU=1; IOMMU_ARGS=(-device amd-iommu,dma-remap=on) ;;
  *) echo 'Unsupported BIOS IOMMU mode' >&2; exit 2 ;;
esac
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -n ${BIOS_REPLAY_SHA256:-} ]]; then
  [[ $BIOS_REPLAY_SHA256 =~ ^[a-f0-9]{64}$ ]] || exit 2
  printf '%s  target/rust-kernel-bios.img\n' "$BIOS_REPLAY_SHA256" | sha256sum -c -
else
  "$ROOT/scripts/build-usertests.sh"
  "$ROOT/scripts/build-bios-img.sh"  # honours BIOS_KERNEL_CMDLINE (e.g. rk.x2apic)
fi
NVME_IMG="$ROOT/target/nvme-scratch.img"
if [[ -n ${BIOS_REPLAY_SHA256:-} ]]; then NVME_IMG=$(mktemp "$ROOT/target/nvme-replay.XXXXXXXX"); fi
truncate -s 8M "$NVME_IMG"
if [[ ! -f "$ROOT/target/dyn-rootfs.tar" ]]; then
  "$ROOT/scripts/build-dyn-rootfs.sh" >/dev/null
fi
dd if="$ROOT/target/dyn-rootfs.tar" of="$NVME_IMG" bs=512 seek=100 conv=notrunc status=none
# Match UEFI's entropy-capable CPU defaults. An explicit -cpu still wins
# for tests of the guest's refusal to launch without hardware entropy.
source "$ROOT/scripts/qemu-cpu-args.sh"
have_kvm=0
[[ ! -w /dev/kvm ]] || have_kvm=1
select_qemu_cpu_args "$have_kvm" ${QEMU_EXTRA_ARGS:-}
set +e
# Console-stall kill (300s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
"$STALL_RUN" "${QEMU_STALL_SECS:-300}" - \
qemu-system-x86_64 -machine q35 -smp 2 -m 256M -nographic -serial stdio -monitor none \
  "${CPU_ARGS[@]}" \
  "${IOMMU_ARGS[@]}" \
  -drive file="$ROOT/target/rust-kernel-bios.img",format=raw,if=ide,snapshot=on \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  ${QEMU_EXTRA_ARGS:-} -no-reboot
rc=$?
set -e
exec bash "$ROOT/scripts/qemu-guest-verdict.sh" "$rc"
