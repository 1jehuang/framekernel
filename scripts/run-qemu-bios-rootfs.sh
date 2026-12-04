#!/usr/bin/env bash
# Plain QEMU has no DMAR/IVRS: the kernel fails closed by default, so this
# dev/bench run opts out explicitly (DMA untranslated, NOT an isolation run).
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
export RK_REQUIRE_IOMMU="${RK_REQUIRE_IOMMU:-0}"
# Metal-shaped workload acceptance in QEMU: boot the hybrid image via its legacy
# BIOS path (as on AWS x86 .metal, which is legacy-bios only) with two NVMe
# controllers, like an EBS boot volume plus an EBS rootfs data volume:
#   - "bootdisk-sim": no rootfs, must never be written (non-QEMU serial)
#   - "ebs-rootfs":   rustc/Cargo USTAR rootfs at LBA 100
# 6 GiB RAM makes SeaBIOS place 64-bit NVMe BARs far above 4 GiB, which the
# boot-bios identity map must cover.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
"$ROOT/scripts/build-usertests.sh"
# ROOTFS_TAR overrides the rustc rootfs (e.g. the Jcode tar; then also set
# BIOS_FEATURES=jcode-workload, QEMU_MEM=16G). The data disk is sized to fit.
if [[ -z "${ROOTFS_TAR:-}" ]]; then
  "$ROOT/scripts/build-rustc-rootfs.sh"
  ROOTFS_TAR="$ROOT/target/rustc-rootfs.tar"
fi
BIOS_LAYOUT=hybrid BIOS_IMG_SIZE="${BIOS_IMG_SIZE:-256M}" "$ROOT/scripts/build-bios-img.sh"
RUN="$ROOT/target/bios-rootfs-run"
mkdir -p "$RUN"
cp "$ROOT/target/rust-kernel-bios.img" "$RUN/boot.img"
truncate -s 0 "$RUN/bootdisk.img"; truncate -s 64M "$RUN/bootdisk.img"
truncate -s 0 "$RUN/rootfs.img"; truncate -s $(( ($(stat -c %s "$ROOTFS_TAR") + 51200) / 1073741824 + 1 ))G "$RUN/rootfs.img"
dd if="$ROOTFS_TAR" of="$RUN/rootfs.img" bs=4M oflag=seek_bytes seek=51200 conv=notrunc status=none
before=$(sha256sum "$RUN/bootdisk.img" | cut -d' ' -f1)
LOG="$RUN/serial.log"
set +e
# Console-stall kill (300s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
: > "$LOG"
"$STALL_RUN" "${QEMU_STALL_SECS:-300}" "$LOG" \
timeout "${QEMU_TIMEOUT_SECONDS:-600}" qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp 2 -m "${QEMU_MEM:-6144M}" \
  -nographic -serial stdio -monitor none \
  -drive file="$RUN/boot.img",format=raw,if=ide,snapshot=on \
  -drive file="$RUN/bootdisk.img",format=raw,if=none,id=a -device nvme,serial=bootdisk-sim,drive=a \
  -drive file="$RUN/rootfs.img",format=raw,if=none,id=b -device nvme,serial=ebs-rootfs,drive=b \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
rc=$?
set -e
echo "QEMU rc=$rc (serial: $LOG)"
# Every acceptance.d/NAME.run shipped in the tar must report success.
mapfile -t RUNS < <(tar -tf "$ROOTFS_TAR" | sed -n 's#^\(\./\)\?workspace/acceptance\.d/\(.*\)\.run$#\2#p')
for stem in "${RUNS[@]}"; do
  grep -aFq "scripted acceptance $stem passed" "$LOG" || { echo "FAIL: scripted acceptance $stem did not pass" >&2; tail -n 20 "$LOG" >&2; exit 1; }
done
echo "scripted acceptance passed: ${RUNS[*]}"
grep -a '^\[verdict\]' "$LOG" || { echo "FAIL: no [verdict] line" >&2; exit 1; }
if [[ "$ROOTFS_TAR" != "$ROOT/target/rustc-rootfs.tar" ]]; then
  RUSTC_MARKERS=()
else
  RUSTC_MARKERS=(
  'spawn acceptance: Command::output cargo --version passed'
  'offline Cargo acceptance: path dependency + build.rs + executable + exact result passed'
  'scripted acceptance 20-cargo-test passed'
  'scripted acceptance 30-cargo-vendor-test passed')
fi
for marker in \
  'mounted NVMe dynamic rootfs' \
  'serial "ebs-rootfs"' \
  "${RUSTC_MARKERS[@]}" \
  ${EXTRA_MARKERS:+"$EXTRA_MARKERS"}; do
  grep -aFq "$marker" "$LOG" || { echo "FAIL: missing marker: $marker" >&2; tail -n 20 "$LOG" >&2; exit 1; }
done
after=$(sha256sum "$RUN/bootdisk.img" | cut -d' ' -f1)
[[ "$before" == "$after" ]] || { echo "FAIL: non-QEMU-serial NVMe disk was written" >&2; exit 1; }
echo "PASS: BIOS-path workloads ran from rootfs on a second NVMe controller; boot-like disk untouched"
