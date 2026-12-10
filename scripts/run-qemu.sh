#!/usr/bin/env bash
set -euo pipefail
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

"$ROOT/scripts/build-usertests.sh"

# The kernel fails closed without an IOMMU (no bus mastering). With IOMMU=1/amd
# require it; a plain run opts out explicitly (DMA untranslated, dev only).
if [[ "${IOMMU:-0}" == "0" ]]; then
  export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
else
  export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-1}"
fi

# x86_64-unknown-uefi is a cross target (unsupported on justrust hosted), so build with rustup's cargo.
if [[ "${RELEASE:-0}" == "1" ]]; then
  rustup run stable cargo build --release -p boot-uefi --target x86_64-unknown-uefi ${FEATURES:+--features "$FEATURES"}
  EFI_BIN="$ROOT/target/x86_64-unknown-uefi/release/boot-uefi.efi"
else
  rustup run stable cargo build -p boot-uefi --target x86_64-unknown-uefi ${FEATURES:+--features "$FEATURES"}
  EFI_BIN="$ROOT/target/x86_64-unknown-uefi/debug/boot-uefi.efi"
fi
"$ROOT/scripts/check-kernel-softfloat.sh" "$EFI_BIN"
# Tenant-noninterference drift gate (docs/LEAN-RUST-LINK.md): no form-lang needed.
python3 "$ROOT/scripts/verus_facts_lean.py" --check
# KP-1: the image's .kentry/.kdata spans are what the Verus KPTI plan assumes.
if command -v llvm-pdbutil >/dev/null && command -v llvm-readobj >/dev/null; then
  python3 "$ROOT/scripts/check-kpti-image.py" --selftest --stamp "$EFI_BIN" "$(dirname "$EFI_BIN")/boot_uefi.pdb"
else
  echo "check-kpti-image: SKIPPED (llvm-pdbutil/llvm-readobj missing)" >&2
fi
# Syscall/AP stack budget on the built image (c29ccef3 #DF: frames outgrew the AP stack).
# Debug image only: the release PDB lacks per-function frame records (LTO).
if [[ "${RELEASE:-0}" == "1" ]]; then
  echo "check-stack-frames: SKIPPED (release image; gate measures the debug build)" >&2
elif command -v llvm-pdbutil >/dev/null; then
  python3 "$ROOT/scripts/check-stack-frames.py" --selftest "$EFI_BIN" "$(dirname "$EFI_BIN")/boot_uefi.pdb" || exit 1
else
  echo "check-stack-frames: SKIPPED (llvm-pdbutil missing)" >&2
fi

ESP="$ROOT/target/esp"
mkdir -p "$ESP/EFI/BOOT"
cp "$EFI_BIN" "$ESP/EFI/BOOT/BOOTX64.EFI"

OVMF="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
if [[ ! -f "$OVMF" ]]; then
  OVMF="/usr/share/ovmf/x64/OVMF_CODE.4m.fd"
fi

NVME_IMG="$ROOT/target/nvme-scratch.img"
truncate -s 8M "$NVME_IMG"
if [[ ! -f "$ROOT/target/dyn-rootfs.tar" || "$ROOT/crates/usertest/tenant_hostile.c" -nt "$ROOT/target/dyn-rootfs.tar" || "$ROOT/scripts/build-dyn-rootfs.sh" -nt "$ROOT/target/dyn-rootfs.tar" ]]; then
  "$ROOT/scripts/build-dyn-rootfs.sh" >/dev/null
fi
# M-lazy-1: (re)index a cached tar too, so boot always takes the lazy mount.
python3 "$ROOT/scripts/rk-tar-index.py" "$ROOT/target/dyn-rootfs.tar" >/dev/null
dd if="$ROOT/target/dyn-rootfs.tar" of="$NVME_IMG" bs=512 seek=100 conv=notrunc status=none

# IOMMU=1 adds an emulated Intel VT-d unit (DMAR); IOMMU=amd adds an AMD-Vi
# unit (IVRS). It must precede the PCI devices it translates.
IOMMU_ARGS=()
if [[ "${IOMMU:-0}" == "1" ]]; then
  IOMMU_ARGS=(-device intel-iommu,aw-bits=48)
elif [[ "${IOMMU:-0}" == "ir" ]]; then
  # VT-d with interrupt remapping (ECAP.IR + QI); KVM uses a split irqchip (MACHINE below).
  IOMMU_ARGS=(-device intel-iommu,aw-bits=48,intremap=on)
elif [[ "${IOMMU:-0}" == "amdir" ]]; then
  IOMMU_ARGS=(-device amd-iommu,dma-remap=on,intremap=on)
elif [[ "${IOMMU:-0}" == "amd" ]]; then
  IOMMU_ARGS=(-device amd-iommu,dma-remap=on)
fi

# PCID + INVPCID so the PCIDE/INVPCID TLB paths run in the gate. TCG has
# neither (QEMU 11 warns and drops them), so use KVM with -cpu host when
# /dev/kvm is usable (the cloud runner). QEMU_KVM=0 forces TCG; QEMU_CPU
# overrides the model (e.g. host,-invpcid for the CR4.PGE fallback); a -cpu
# in QEMU_EXTRA_ARGS wins.
source "$ROOT/scripts/qemu-cpu-args.sh"
have_kvm=0
[[ ! -w /dev/kvm ]] || have_kvm=1
select_qemu_cpu_args "$have_kvm" ${QEMU_EXTRA_ARGS:-}
# Interrupt remapping under KVM needs a split irqchip (QEMU rejects
# intremap=on with kernel-irqchip=on, the KVM default).
MACHINE=q35
if [[ "${IOMMU:-0}" == ir || "${IOMMU:-0}" == amdir ]] && [[ $effective_accel == kvm ]]; then
  MACHINE=q35,kernel-irqchip=split
fi

set +e
# Console-stall kill (300s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
"$STALL_RUN" "${QEMU_STALL_SECS:-300}" - \
qemu-system-x86_64 \
  -machine "$MACHINE" \
  "${CPU_ARGS[@]}" \
  "${IOMMU_ARGS[@]}" \
  -smp "${SMP:-2}" \
  -m "${MEM:-256M}" \
  -nographic \
  -serial stdio \
  -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
  -drive format=raw,file=fat:rw:"$ESP" \
  -drive file="$NVME_IMG",format=raw,if=none,id=nvm \
  -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
  ${QEMU_EXTRA_ARGS:-} \
  -no-reboot
rc=$?
set -e

exec bash "$ROOT/scripts/qemu-guest-verdict.sh" "$rc"
