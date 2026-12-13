#!/usr/bin/env bash
# Require translated DMA and interrupt remapping throughout the five boots.
STALL_RUN="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/stall-run.sh"
export RK_REQUIRE_IOMMU=1
# Live snapshot phase 3d two-boot test: a sealed image exported on one boot
# imports and thaws on the next boot with the same firmware host key
# (UEFI variable RkSnapKey, NV+BS only) and is refused otherwise.
#   boot 1  key A          snap_xboot exports, hex image captured from serial
#   boot 2  key A          import + thaw; clone checks memory and clocks
#   boot 3  key B          import refused (different host key)
#   boot 4  key A + RT     kernel refuses the runtime-visible variable, import refused
#   boot 5  key A          distinct compiled launch principal, import refused
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
umask 077
if [[ -n ${XBOOT_RUN_DIR:-} ]]; then
  RUN=$XBOOT_RUN_DIR
  mkdir -p -- "$RUN"
  [[ -z $(find "$RUN" -mindepth 1 -maxdepth 1 -print -quit) ]] || {
    echo "xboot: refusing nonempty run directory: $RUN" >&2; exit 1;
  }
else
  mkdir -p target/xboot
  RUN=$(mktemp -d "$ROOT/target/xboot/run.XXXXXXXX")
fi
printf 'xboot: evidence directory: %s\n' "$RUN"
{ git rev-parse HEAD; git status --porcelain=v1; } > "$RUN/source-state.txt"


"$ROOT/scripts/build-usertests.sh" >/dev/null
rustup run stable cargo build --release --features xboot-principal -p boot-uefi --target x86_64-unknown-uefi
ESP="$RUN/esp"; mkdir -p "$ESP/EFI/BOOT"
cp target/x86_64-unknown-uefi/release/boot-uefi.efi "$ESP/EFI/BOOT/BOOTX64.EFI"
mkdir "$RUN/receiver-images"
cp "$ESP/EFI/BOOT/BOOTX64.EFI" "$RUN/receiver-images/owner.efi"
cp target/x86_64-unknown-uefi/release/boot_uefi.pdb "$RUN/receiver-images/owner.pdb"

# CODE and VARS must come from the same firmware build.
if [[ -f /usr/share/edk2/x64/OVMF_VARS.4m.fd ]]; then
  OVMF=/usr/share/edk2/x64/OVMF_CODE.4m.fd; VARS_TMPL=/usr/share/edk2/x64/OVMF_VARS.4m.fd
else
  OVMF=/usr/share/OVMF/OVMF_CODE_4M.fd; VARS_TMPL=/usr/share/OVMF/OVMF_VARS_4M.fd
fi

STAGE="$RUN/rootfs"; mkdir -p "$STAGE/bin" "$STAGE/xboot"
cc -O2 -static crates/usertest/snap_xboot.c -o "$STAGE/bin/snap_xboot"
# MAP_SHARED file of the image: the same bytes on every boot (i*13+1).
python3 -c 'import sys; sys.stdout.buffer.write(bytes((i * 13 + 1) & 255 for i in range(8192)))' \
  > "$STAGE/xboot/shared.dat"

# Every boot starts with the clean base. Only the sealed snapshot can
# supply the pending tracked bytes and the entirely new file on boot 2.
printf 'base\n' > "$STAGE/xboot/tracked"

mkvars() { # name attr hexbyte
  python3 scripts/ovmf-set-var.py "$VARS_TMPL" "$RUN/$1.fd" RkSnapKey \
    5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13 "$2" "$(printf "$3%.0s" $(seq 32))"
}
mkvars keyA 3 a5; mkvars keyB 3 5a; mkvars keyRT 7 a5

boot() { # n vars
  local n=$1 vars=$2 img="$RUN/nvme$1.img"
  tar --format=ustar -C "$STAGE" -cf "$RUN/rootfs$n.tar" bin xboot
  if [[ $n != 1 ]]; then
    # Verify the sealed object actually staged for this fresh receiver, not
    # just its length or the boot-local snapshot handle returned by IMPORT.
    tar -xOf "$RUN/rootfs$n.tar" xboot/in.img | sha256sum > "$RUN/boot$n-image.sha256"
    cmp "$RUN/export-image.sha256" "$RUN/boot$n-image.sha256"
  fi
  truncate -s 64M "$img"
  dd if="$RUN/rootfs$n.tar" of="$img" bs=512 seek=100 conv=notrunc status=none
  cmp -n "$(stat -c %s "$RUN/rootfs$n.tar")" "$RUN/rootfs$n.tar" "$img" 0 51200
  set +e
  # Console-stall kill (180s quiet, rc=117 "GATE STALL"): a frozen QEMU must not hold the runner.
  : > "$RUN/boot$n.log"
  "$STALL_RUN" "${QEMU_STALL_SECS:-180}" "$RUN/boot$n.log" \
  timeout 300 qemu-system-x86_64 -machine q35,kernel-irqchip=split -device intel-iommu,aw-bits=48,intremap=on -enable-kvm -cpu host -smp 2 -m 1G \
    -nic user,model=e1000e,restrict=on -nographic -serial stdio -monitor none \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF" \
    -drive if=pflash,format=raw,file="$RUN/$vars.fd" \
    -drive format=raw,file=fat:rw:"$ESP" \
    -drive file="$img",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot
  local rc=$?
  set -e
  grep -av '^[0-9a-f]\{64,\}$' "$RUN/boot$n.log" | grep -aE 'host key|XBOOT-(IMG|END|THAWED|LOCAL-THAWED|REJECTED)|acct\] snapshot|snap_xboot|PANIC|CHECK' | sed "s/^/[boot$n] /"
  [[ $rc -eq 33 ]] || { echo "boot $n: QEMU rc=$rc" >&2; tail -30 "$RUN/boot$n.log" >&2; exit 1; }
  python3 scripts/check-dma-ledger.py "$RUN/boot$n.log" --backend VT-d
  python3 scripts/check-live-worker-boot.py xboot "$RUN/boot$n.log"
}
need() { grep -aq "$2" "$RUN/boot$1.log" || { echo "boot $1: missing '$2'" >&2; exit 1; }; }

sha256sum "$ESP/EFI/BOOT/BOOTX64.EFI" "$STAGE/bin/snap_xboot" "$OVMF" "$VARS_TMPL" > "$RUN/input-sha256.txt"
qemu-system-x86_64 --version > "$RUN/qemu-version.txt"
boot 1 keyA
need 1 'snapshot host key: Firmware'; need 1 XBOOT-LOCAL-THAWED; need 1 XBOOT-END
python3 scripts/extract-xboot-image.py "$RUN/boot1.log" "$RUN/export.img"
python3 scripts/xboot_store.py publish "$RUN/store" workspace "$RUN/export.img" > "$RUN/published.digest"
digest=$(sha256sum < "$RUN/export.img" | cut -d' ' -f1)
cmp <(printf '%s\n' "$digest") "$RUN/published.digest"
python3 scripts/xboot_store.py read-digest "$RUN/store" "$digest" "$STAGE/xboot/in.img"
want=$(stat -c %s "$STAGE/xboot/in.img")

sha256sum < "$RUN/export.img" > "$RUN/export-image.sha256"
boot 2 keyA; need 2 'snapshot host key: Firmware'; need 2 XBOOT-TRUNCATED-UNPUBLISHED; need 2 XBOOT-THAWED
touch "$STAGE/xboot/expect_reject"
# Missing firmware keys also reject the image via the per-boot fallback.
# That must not count as a successful wrong-provisioned-key control.
boot 3 keyB; need 3 'snapshot host key: Firmware'; need 3 XBOOT-REJECTED
boot 4 keyRT; need 4 'snapshot host key: Rejected'; need 4 XBOOT-REJECTED
rustup run stable cargo build --release --features xboot-peer -p boot-uefi --target x86_64-unknown-uefi
cp target/x86_64-unknown-uefi/release/boot-uefi.efi "$ESP/EFI/BOOT/BOOTX64.EFI"
cp "$ESP/EFI/BOOT/BOOTX64.EFI" "$RUN/receiver-images/peer.efi"
cp target/x86_64-unknown-uefi/release/boot_uefi.pdb "$RUN/receiver-images/peer.pdb"
(cd "$RUN/receiver-images" && sha256sum owner.efi owner.pdb peer.efi peer.pdb > SHA256SUMS)
for principal in owner peer; do
  scripts/verify-entry-asm.py --with-usercopy "$RUN/receiver-images/$principal.efi" \
    "$RUN/receiver-images/$principal.pdb" | tee "$RUN/receiver-images/$principal.entry.log"
done
if cmp -s "$RUN/receiver-images/owner.efi" "$RUN/receiver-images/peer.efi"; then
  echo 'xboot: distinct launch principals unexpectedly have identical fixture images' >&2
  exit 1
fi
boot 5 keyA; need 5 'snapshot host key: Firmware'; need 5 XBOOT-REJECTED
python3 -B scripts/check-xboot-receiver-bytes.py "$RUN"
echo "xboot: PASS (image $want bytes)"
