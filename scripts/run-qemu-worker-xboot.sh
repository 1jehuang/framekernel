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
scale=${XBOOT_SCALE:-0}; flags=(); mem=8G
case $scale in
  1) flags=(-DXBOOT_SCALE); mem=16G
     cc -Wall -Wextra -Werror -O2 -Icrates/usertest -xc - -o "$d/seed" <<'C'
#include "worker_xboot_workspace.h"
int main(int argc, char **argv) {
  if (argc != 2) return 2;
  for (unsigned p = 0; p < 1023; ++p)
    if (workspace_part(argv[1], p, 1)) return 1;
  return 0;
}
C
     [[ ! -e $d/root/workspace/part-1023 ]]
     "$d/seed" "$d/root/workspace" ;;
  0) ;;
  *) exit 2 ;;
esac
fixture=$d/root/bin/snap_xboot
cc -Wall -Wextra -Werror -O2 -static "${flags[@]}" -DPORTABLE_PROBE -DCROSS_BOOT_EXPORT crates/usertest/live_worker_thaw.c -o "$d/root/bin/worker_producer"
# Every producer base file is authenticated, including the dispatcher.
cc -Wall -Wextra -Werror -O2 -static "${flags[@]}" crates/usertest/worker_xboot_receiver.c -o "$d/root/bin/worker_receiver"
cc -Wall -Wextra -Werror -O2 -static -xc - -o "$fixture" <<'C'
#include <unistd.h>
#include <errno.h>
int main(void) {
  if (access("/xboot/in.img", F_OK) == 0)
    execl("/bin/worker_receiver", "worker_receiver", (char *)0);
  else if (errno == ENOENT)
    execl("/bin/worker_producer", "worker_producer", (char *)0);
  return 127;
}
C
code=/usr/share/edk2/x64/OVMF_CODE.4m.fd; vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
if [[ ! -f $code ]]; then code=/usr/share/OVMF/OVMF_CODE_4M.fd; vars=/usr/share/OVMF/OVMF_VARS_4M.fd; fi
sha256sum "$OWNER_EFI" "$PEER_EFI" "$fixture" "$d/root/bin/worker_receiver" "$d/root/bin/worker_producer" "$d/root/bin/jcode" "$code" "$vars" > "$d/inputs.sha256"
# Pin before any boot, including before fetching the replacement base.
mapfile -t pins < <(cut -d' ' -f1 "$d/inputs.sha256")
media=$d
mono() { python3 -c 'import time; print(time.monotonic_ns())'; }
boot() {
  local tag=$1 efi=$2 attr=$3 key=$4 rc=0
  cp "$efi" "$d/esp/EFI/BOOT/BOOTX64.EFI"
  python3 scripts/ovmf-set-var.py "$vars" "$d/$tag.fd" RkSnapKey 5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13 "$attr" "$(printf "$key%.0s" {1..32})"
  tar --sort=name --format=ustar -C "$media/root" -cf "$media/root.tar" bin workspace usr lib64 xboot
  if [[ $tag != producer ]]; then tar -xOf "$media/root.tar" xboot/in.img | sha256sum | cmp - "$d/export.sha256"; fi
  truncate -s 0 "$media/disk"; truncate -s $(( $(stat -c %s "$media/root.tar") + 67108864 )) "$media/disk"
  dd if="$media/root.tar" of="$media/disk" bs=1M oflag=seek_bytes seek=51200 conv=notrunc status=none
  local expected=${pins[0]}
  if [[ $tag == peer ]]; then expected=${pins[1]}; fi
  local -a check_inputs=(python3 scripts/check-live-worker-inputs.py "$d" "$expected" "${pins[5]}" --xboot-media "$media")
  "${check_inputs[@]}" | tee "$d/$tag.staging"
  local timing=()
  if [[ $tag == receiver && $scale == 1 ]]; then echo $(( $(mono) - stage_start )) > "$d/staging_ns"; timing=(python3 scripts/time-worker-xboot.py "$d/elapsed_ns"); fi
  scripts/stall-run.sh 90 "$d/$tag.log" timeout -k 3 300 "${timing[@]}" qemu-system-x86_64 -rtc clock=vm -machine q35,kernel-irqchip=split -device intel-iommu,aw-bits=48,intremap=on -enable-kvm -cpu host -smp 1 -m "$mem" -nic user,model=e1000e,restrict=on -nographic -serial stdio -monitor none -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$d/$tag.fd" -drive if=none,id=espdisk,format=raw,file=fat:rw:"$d/esp" -device ide-hd,drive=espdisk,bootindex=1 -drive file="$media/disk",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot || rc=$?
  [[ $rc == 33 ]] || return 1; local source=Firmware; [[ $attr != 7 ]] || source=Rejected
  "${check_inputs[@]}" | tee "$d/$tag.after" | cmp - "$d/$tag.staging"
  python3 scripts/check-live-worker-boot.py xboot "$d/$tag.log"
  python3 scripts/check-dma-ledger.py "$d/$tag.log" --backend VT-d
  grep -aq "snapshot host key: $source" "$d/$tag.log"
}
boot producer "$OWNER_EFI" 3 a5
grep -aEq '^XBOOT-LOCAL-IMPORT handle=[1-9][0-9]* errno=0' "$d/producer.log"
python3 scripts/extract-xboot-image.py "$d/producer.log" "$d/export.img"
sha256sum < "$d/export.img" > "$d/export.sha256"
read -r export_digest _ < "$d/export.sha256"
python3 scripts/xboot_store.py publish "$d/store" worker "$d/export.img" | grep -Fx "$export_digest"
# Model another writer advancing the disposable head after acknowledgement.
# A sentinel, deliberately not a bootable image, makes a latest-head fallback
# observable without confusing a second successful continuation with this one.
printf 'worker recovery head-change control\n' > "$d/successor"
successor_digest=$(sha256sum < "$d/successor" | cut -d' ' -f1)
[[ $successor_digest != "$export_digest" ]]
python3 scripts/xboot_store.py publish "$d/store" worker "$d/successor" --expected "$export_digest" | grep -Fx "$successor_digest"
python3 scripts/xboot_store.py read "$d/store" worker "$d/current-head"
cmp "$d/successor" "$d/current-head"
if [[ $scale == 1 ]]; then
  # Pin the exact pre-boot base independently of the store's mutable head.
  sha256sum < "$d/root.tar" > "$d/base.sha256"
  read -r base_digest _ < "$d/base.sha256"
  python3 scripts/xboot_store.py publish "$d/store" base "$d/root.tar" | grep -Fx "$base_digest"
  media=$d/replacement
  mkdir "$media"  # Must be new: no receiver root, tar, or disk to fall back to.
  stage_start=$(mono)
  python3 scripts/xboot_store.py read-digest "$d/store" "$base_digest" "$media/base.tar"
  echo $(( $(mono) - stage_start )) > "$d/base_fetch_ns"
  mkdir "$media/root"
  # Import authenticates file modes as well as payloads. Do not let umask
  # 077 rewrite the producer's permissions when unpacking the trusted tar.
  tar --same-permissions -C "$media/root" -xf "$media/base.tar"
  tar --sort=name --format=ustar -C "$media/root" -cf - bin workspace usr lib64 xboot |
    sha256sum | cmp - "$d/base.sha256"
  fixture=$media/root/bin/snap_xboot
fi
# Restore the acknowledged object, not whichever head a later writer installed.
python3 scripts/xboot_store.py read-digest "$d/store" "$export_digest" "$media/root/xboot/in.img"
# Keep independent control evidence even if the owner cannot continue.
owner_rc=0
(set -e; boot receiver "$OWNER_EFI" 3 a5) & owner_pid=$!
wait "$owner_pid" || owner_rc=$?
touch "$media/root/xboot/reject"
boot wrongkey "$OWNER_EFI" 3 5a
boot runtime "$OWNER_EFI" 7 a5
boot peer "$PEER_EFI" 3 a5
# Even the pre-snapshot dispatcher belongs to the authenticated base.
printf x >> "$fixture"
boot stale_base "$OWNER_EFI" 3 a5
for tag in wrongkey runtime peer stale_base; do grep -aq '^WORKER-XBOOT-REJECTED' "$d/$tag.log"; done
[[ $owner_rc == 0 ]] || { echo "owner boot failed; see $d/receiver.log" >&2; exit "$owner_rc"; }
python3 scripts/check-worker-xboot.py "$d" "$scale"
echo 'worker xboot: PASS'
