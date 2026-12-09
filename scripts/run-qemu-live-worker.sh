#!/usr/bin/env bash
# Private version of the xboot guest fixture layout. Consume a prebuilt
# RK_REQUIRE_IOMMU=0 EFI, never rebuild/overwrite shared snapshot inputs.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PEER_EFI:?select an EFI explicitly or use run-qemu-live-worker-revision.sh}"
: "${PEER_WORKER_BIN:?set to the local prebuilt jcode executable}"
D=$(mktemp -d "$PWD/target/live-worker.XXXXXXXX")
echo "live-worker evidence: $D"
mkdir -p "$D/esp/EFI/BOOT" "$D/root/bin"
cp "$PEER_EFI" "$D/esp/EFI/BOOT/BOOTX64.EFI"
# Reuse the kernel's single-program snapshot acceptance entry point.
mkdir -p "$D/root/"{workspace,usr/lib,lib64}
printf '%s\n' framekernel-read-peer > "$D/root/workspace/peer.txt"
cp "$PEER_WORKER_BIN" "$D/root/bin/jcode"
ram=8G
ldd "$PEER_WORKER_BIN" > "$D/ldd.txt"
while read -r lib; do cp -L "$lib" "$D/root/usr/lib/"; done < <(awk '$2 == "=>" && $3 ~ /^\// {print $3}' "$D/ldd.txt")
cp -L /lib64/ld-linux-x86-64.so.2 "$D/root/lib64/"
fixture=live_worker_thaw
case "${LIVE_TRANSPORT:-internal}" in
  internal) ;;
  rebind) fixture=rebind_worker_thaw ;;
  external) fixture=external_worker_thaw ;;
  *) echo 'LIVE_TRANSPORT must be internal, external or rebind' >&2; exit 2 ;;
esac
cc -Wall -Wextra -Werror -O2 -static "crates/usertest/$fixture.c" -o "$D/root/bin/snap_xboot"
sha256sum "$PEER_WORKER_BIN" "$D/root/bin/jcode" > "$D/worker.sha256"
tar --format=ustar -C "$D/root" -cf "$D/root.tar" bin workspace usr lib64
truncate -s $(( $(stat -c %s "$D/root.tar") + 64*1024*1024 )) "$D/nvme.img"
dd if="$D/root.tar" of="$D/nvme.img" bs=512 seek=100 conv=notrunc status=none
if [[ -f /usr/share/edk2/x64/OVMF_CODE.4m.fd ]]; then
  code=/usr/share/edk2/x64/OVMF_CODE.4m.fd; vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
else
  code=/usr/share/OVMF/OVMF_CODE_4M.fd; vars=/usr/share/OVMF/OVMF_VARS_4M.fd
fi
cp "$vars" "$D/vars.fd"
sha256sum "$D/esp/EFI/BOOT/BOOTX64.EFI" "$D/root.tar" "$code" "$vars" > "$D/inputs.sha256"
rc=0
scripts/stall-run.sh 90 "$D/serial.log" timeout 240 qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp "${LIVE_SMP:-1}" -m "${PEER_RAM:-$ram}" -nic none -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$D/vars.fd" \
  -drive format=raw,file=fat:rw:"$D/esp" -drive file="$D/nvme.img",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot || rc=$?
[[ $rc == 33 ]] || { tail -40 "$D/serial.log"; exit 1; }
if [[ $fixture == rebind_worker_thaw ]]; then
  diff -u <(printf '%s\n' REBIND-REAP REBIND-REFUSED-PIPES-INTACT REBIND-PASS) <(tr -d '\r' < "$D/serial.log" | grep '^REBIND-')
elif [[ $fixture == external_worker_thaw ]]; then
  diff -u <(printf '%s\n' EXT-RPC-1 EXT-THAW-EOF-EPIPE EXT-RESTORED-WORKER-EXIT-0 EXT-RPC-2 EXT-PASS) <(tr -d '\r' < "$D/serial.log" | grep '^EXT-')
else
  python3 scripts/check-live-worker-thaw.py "$D/serial.log"
fi
