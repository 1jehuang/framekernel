#!/usr/bin/env bash
# Private version of the xboot guest fixture layout. Consume a prebuilt
# RK_REQUIRE_IOMMU=0 EFI, never rebuild/overwrite shared snapshot inputs.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PEER_EFI:?select a fixture EFI or use run-qemu-quota-peer-revision.sh}"
mkdir -p target
D=$(mktemp -d "$PWD/target/quota-peer.XXXXXXXX")
echo "quota-peer evidence: $D"
mkdir -p "$D/esp/EFI/BOOT" "$D/root/bin"
cp "$PEER_EFI" "$D/esp/EFI/BOOT/BOOTX64.EFI"
# Reuse the kernel's single-program snapshot acceptance entry point.
if [[ -n ${PEER_WORKER_BIN:-} ]]; then
  calls=${PEER_WORKER_CALLS:-32}
  [[ $calls =~ ^[1-9][0-9]{0,3}$ ]] || { echo 'PEER_WORKER_CALLS must be 1..9999' >&2; exit 2; }
  order=${PEER_ORDER:-isolated-first}
  flags=()
  case $order in isolated-first) ;; pressure-first) flags+=(-DPRESSURE_FIRST);; *) exit 2;; esac
  printf 'worker_calls_per_arm=%s\norder=%s\n' "$calls" "$order" > "$D/plan.txt"
  mkdir -p "$D/root/"{workspace,usr/lib,lib64}
  printf '%s\n' framekernel-read-peer > "$D/root/workspace/peer.txt"
  cp "$PEER_WORKER_BIN" "$D/root/bin/jcode"
  ram=8G
  ldd "$PEER_WORKER_BIN" > "$D/ldd.txt"
  while read -r lib; do cp -L "$lib" "$D/root/usr/lib/"; done < <(awk '$2 == "=>" && $3 ~ /^\// {print $3}' "$D/ldd.txt")
  cp -L /lib64/ld-linux-x86-64.so.2 "$D/root/lib64/"
  cc -DWORKER_PEER -DWORKER_CALLS="$calls" "${flags[@]}" -Wall -Wextra -Werror -O2 -static crates/usertest/quota_peer_read.c -o "$D/root/bin/snap_xboot"
  sha256sum "$PEER_WORKER_BIN" "$D/root/bin/jcode" > "$D/worker.sha256"
  tar --format=ustar -C "$D/root" -cf "$D/root.tar" bin workspace usr lib64
else
  ram=1G
  cc -Wall -Wextra -Werror -O2 -static crates/usertest/quota_peer_read.c -o "$D/root/bin/snap_xboot"
  python3 -c 'import sys; sys.stdout.buffer.write(bytes((i*11+j*13)&255 for i in range(32) for j in range(4096)))' > "$D/root/peer.dat"
  tar --format=ustar -C "$D/root" -cf "$D/root.tar" bin peer.dat
fi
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
scripts/stall-run.sh 90 "$D/serial.log" timeout 240 qemu-system-x86_64 -machine q35 -enable-kvm -cpu host -smp 2 -m "${PEER_RAM:-$ram}" -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$D/vars.fd" \
  -drive format=raw,file=fat:rw:"$D/esp" -drive file="$D/nvme.img",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot || rc=$?
[[ $rc == 33 ]] || { tail -40 "$D/serial.log"; exit 1; }
python3 scripts/check-quota-cleanup.py "$D/serial.log"
if [[ -n ${PEER_WORKER_BIN:-} ]]; then exec python3 scripts/report-worker-peer.py "$D/serial.log" "$calls" "$order"; fi
python3 scripts/report-quota-peer.py "$D/serial.log"
