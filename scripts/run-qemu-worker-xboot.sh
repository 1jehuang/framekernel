#!/usr/bin/env bash
# Inputs: matched owner/peer principal EFI pair and same-boot worker fixture root.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
: "${OWNER_EFI:?}" "${PEER_EFI:?}" "${WORKER_ROOT:?}"
d=$(mktemp -d "$PWD/target/worker-xboot.XXXXXXXX"); echo "$d"
mkdir -p "$d/esp/EFI/BOOT" "$d/root/xboot"
cp -a --reflink=auto "$WORKER_ROOT/." "$d/root/"
[[ ! -e $d/root/xboot/in.img && ! -e $d/root/xboot/reject ]]
fixture=$d/root/bin/snap_xboot
cc -Wall -Wextra -Werror -O2 -static -DPORTABLE_PROBE -DCROSS_BOOT_EXPORT crates/usertest/live_worker_thaw.c -o "$d/root/bin/worker_producer"
# Keep the frozen controller's file-backed executable immutable on all boots.
# Only this tiny pre-snapshot dispatcher is replaced by the no-launch receiver.
cc -Wall -Wextra -Werror -O2 -static -xc - -o "$fixture" <<'C'
#include <unistd.h>
int main(void) { execl("/bin/worker_producer", "worker_producer", (char *)0); return 127; }
C
code=/usr/share/edk2/x64/OVMF_CODE.4m.fd; vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
if [[ ! -f $code ]]; then code=/usr/share/OVMF/OVMF_CODE_4M.fd; vars=/usr/share/OVMF/OVMF_VARS_4M.fd; fi
sha256sum "$OWNER_EFI" "$PEER_EFI" "$fixture" "$d/root/bin/worker_producer" "$d/root/bin/jcode" "$code" "$vars" > "$d/inputs.sha256"
boot() {
  local tag=$1 efi=$2 attr=$3 key=$4 rc=0
  cp "$efi" "$d/esp/EFI/BOOT/BOOTX64.EFI"
  python3 scripts/ovmf-set-var.py "$vars" "$d/$tag.fd" RkSnapKey 5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13 "$attr" "$(printf "$key%.0s" {1..32})"
  tar --format=ustar -C "$d/root" -cf "$d/root.tar" bin workspace usr lib64 xboot
  if [[ $tag != producer ]]; then tar -xOf "$d/root.tar" xboot/in.img | sha256sum | cmp - "$d/export.sha256"; fi
  truncate -s 0 "$d/disk"; truncate -s $(( $(stat -c %s "$d/root.tar") + 67108864 )) "$d/disk"
  dd if="$d/root.tar" of="$d/disk" bs=512 seek=100 conv=notrunc status=none
  scripts/stall-run.sh 90 "$d/$tag.log" timeout -k 3 300 qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp 1 -m 8G -nic none -nographic -serial stdio -monitor none -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$d/$tag.fd" -drive format=raw,file=fat:rw:"$d/esp" -drive file="$d/disk",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot || rc=$?
  [[ $rc == 33 ]]; local source=Firmware; [[ $attr != 7 ]] || source=Rejected
  grep -aq "snapshot host key: $source" "$d/$tag.log"
}
boot producer "$OWNER_EFI" 3 a5
python3 scripts/extract-xboot-image.py "$d/producer.log" "$d/export.img"
sha256sum < "$d/export.img" > "$d/export.sha256"
python3 scripts/xboot_store.py publish "$d/store" worker "$d/export.img"
python3 scripts/xboot_store.py read "$d/store" worker "$d/root/xboot/in.img"
cc -Wall -Wextra -Werror -O2 -static crates/usertest/worker_xboot_receiver.c -o "$fixture"
boot receiver "$OWNER_EFI" 3 a5
grep -aq '^LIVE-RPC controller=[0-9]* id=2 ok' "$d/receiver.log"; grep -aq '^WORKER-XBOOT-PASS' "$d/receiver.log"
touch "$d/root/xboot/reject"
boot wrongkey "$OWNER_EFI" 3 5a
boot runtime "$OWNER_EFI" 7 a5
boot peer "$PEER_EFI" 3 a5
for tag in wrongkey runtime peer; do grep -aq '^WORKER-XBOOT-REJECTED' "$d/$tag.log"; done
python3 scripts/check-worker-xboot.py "$d"
echo 'worker xboot: PASS'
