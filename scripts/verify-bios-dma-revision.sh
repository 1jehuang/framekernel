#!/usr/bin/env bash
# One immutable BIOS disk, two translated boots and one missing-unit control.
set -euo pipefail
cd "$(dirname "$0")/.."
export GIT_NO_REPLACE_OBJECTS=1
rev=$(git rev-parse --verify --end-of-options "${1:-HEAD}^{commit}")
git cat-file -e "$rev:scripts/verify-bios-dma-revision.sh" || {
  echo 'FAIL: revision predates digest-bound BIOS replay' >&2; exit 1;
}
mkdir -p target
run=$(mktemp -d "$PWD/target/bios-dma.XXXXXXXX")
echo "BIOS DMA revision: $rev in $run"
git archive "$rev" | tar -xf - -C "$run"
tree=$(git rev-parse "$rev^{tree}")
python3 -I scripts/check-revision-tree.py "$tree" "$run"
printf '%s\n' "$rev" > "$run/revision"
printf '%s\n' "$tree" > "$run/source-tree"
cd "$run"
unset BIOS_REPLAY_SHA256 BIOS_FEATURES BIOS_RUSTFLAGS BIOS_KERNEL_CMDLINE QEMU_EXTRA_ARGS AMD_IOMMU_LOG
export BIOS_LAYOUT=mbr BIOS_ELF_ONLY=0 RELEASE=1 RK_REQUIRE_IOMMU=1 AMD_IOMMU_MODE=amd
scripts/build-usertests.sh
scripts/build-bios-img.sh
disk=target/rust-kernel-bios.img
elf=target/bios/x86_64-unknown-none/release/boot-bios
mtype -i "$disk@@1048576" ::/kernel.elf | cmp - "$elf"
sha256sum "$disk" "$elf" > artifacts.sha256
read -r BIOS_REPLAY_SHA256 _ < artifacts.sha256
export BIOS_REPLAY_SHA256
wrong=0${BIOS_REPLAY_SHA256:1}
if [[ $wrong == "$BIOS_REPLAY_SHA256" ]]; then wrong=1${BIOS_REPLAY_SHA256:1}; fi
if BIOS_REPLAY_SHA256=$wrong scripts/run-qemu-bios.sh > mismatch.log 2>&1; then
  echo 'FAIL: accepted wrong BIOS disk digest' >&2; exit 1
fi
grep -Fx 'target/rust-kernel-bios.img: FAILED' mismatch.log
scripts/verify-bios-lean.sh "$elf" | tee proof.log
scripts/run-qemu-iommu.sh --bios
scripts/run-qemu-amd-iommu.sh --bios
scripts/run-qemu-iommu-required.sh --bios
for log in target/qemu-bios-{iommu,amd-iommu,iommu-required}-serial.log; do
  [[ $(head -n1 "$log") == 'target/rust-kernel-bios.img: OK' ]] || {
    echo "FAIL: missing disk verification in $log" >&2; exit 1;
  }
done
sha256sum -c artifacts.sha256
echo "PASS: BIOS $rev linked handoff, VT-d, AMD-Vi and missing-unit refusal"
