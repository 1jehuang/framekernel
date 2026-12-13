#!/usr/bin/env bash
# Private version of the xboot guest fixture layout. Consume a prebuilt
# EFI (host mode requires VT-d and a firmware quota), never rebuild/overwrite shared snapshot inputs.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${PEER_EFI:?select an EFI explicitly or use run-qemu-live-worker-revision.sh}"
: "${PEER_WORKER_BIN:?set to the local prebuilt jcode executable}"
efi_sha=${LIVE_EFI_SHA256-$(sha256sum < "$PEER_EFI" | cut -d' ' -f1)}
worker_sha=${LIVE_WORKER_SHA256-$(sha256sum < "$PEER_WORKER_BIN" | cut -d' ' -f1)}
D=$(mktemp -d "$PWD/target/live-worker.XXXXXXXX")
echo "live-worker evidence: $D"
mkdir -p "$D/esp/EFI/BOOT" "$D/root/bin"
cp "$PEER_EFI" "$D/esp/EFI/BOOT/BOOTX64.EFI"
# Reuse the kernel's single-program snapshot acceptance entry point.
mkdir -p "$D/root/"{workspace,usr/lib,lib64}
printf '%s\n' framekernel-read-peer > "$D/root/workspace/peer.txt"
cp "$PEER_WORKER_BIN" "$D/root/bin/jcode"
[[ $(sha256sum < "$D/root/bin/jcode" | cut -d" " -f1) == "$worker_sha" ]] || { echo "live-worker: worker changed before staging" >&2; exit 1; }
ram=8G
ldd "$D/root/bin/jcode" > "$D/ldd.txt"
while read -r lib; do cp -L "$lib" "$D/root/usr/lib/"; done < <(awk '$2 == "=>" && $3 ~ /^\// {print $3}' "$D/ldd.txt")
cp -L /lib64/ld-linux-x86-64.so.2 "$D/root/lib64/"
fixture=live_worker_thaw
program=snap_xboot
cflags=()
net=(-nic none)
iommu=()
machine=q35
case "${LIVE_TRANSPORT:-internal}" in
  internal) ;;
  portable) cflags=(-DPORTABLE_PROBE) ;;
  footprint)
    [[ ${LIVE_SMP:-1} == 1 ]] || { echo 'footprint census requires exactly one vCPU' >&2; exit 2; }
    cflags=(-DFOOTPRINT_PROBE) ;;
  host)
    machine=q35,kernel-irqchip=split
    iommu=(-device intel-iommu,aw-bits=48,intremap=on)
    for i in {0..15}; do
      printf 'batch-%s-end\n' "$i" > "$D/root/workspace/batch-$i"
    done
    for tool in bash rg sleep git python3 node; do
      cp -L "/bin/$tool" "$D/root/bin/$tool"
      ldd "/bin/$tool" > "$D/$tool.ldd"
      while read -r lib; do cp -L "$lib" "$D/root/usr/lib/"; done < <(awk '$2 == "=>" && $3 ~ /^\// {print $3}' "$D/$tool.ldd")
    done
    py_lib=$(/bin/python3 -I -S -c 'import sys; print(sys._stdlib_dir)')
    mkdir -p "$D/root$py_lib/lib-dynload"
    # Stage only standard library source, never site packages or bytecode caches.
    [[ $py_lib == /usr/lib/python* && -d $py_lib/encodings ]]
    for pkg in encodings re collections; do
      mkdir -p "$D/root$py_lib/$pkg"
      cp "$py_lib/$pkg"/*.py "$D/root$py_lib/$pkg/"
    done
    cp "$py_lib"/*.py "$D/root$py_lib/"
    cp crates/usertest/jcode_cli_probe.sh "$D/root/bin/cli-probe.sh"
    cp crates/usertest/jcode_mcp_probe.sh "$D/root/bin/mcp-probe.sh"
    cp "$D/root/bin/bash" "$D/root/bin/sh"
    mkdir -p "$D/root/tmp"
    fixture=rebind_worker_thaw; program=snap_host_worker; cflags=(-DHOST_WORKER_PROBE)
    # Short socket path in a mode-0700 directory. No host TCP listener or
    # hostfwd, no default slirp egress. Only the one guestfwd is reachable.
    sockdir=$(mktemp -d /tmp/rk-worker.XXXXXXXX)
    timeout -k 2 245 python3 scripts/live-worker-host.py "$sockdir/client" >"$D/host.log" 2>&1 &
    client=$!
    trap 'kill "$client" 2>/dev/null || :; rm -f "$sockdir/client"; rmdir "$sockdir"' EXIT
    for ((i=0; i<100; i++)); do [[ ! -S $sockdir/client ]] || break; sleep .05; done
    [[ -S $sockdir/client ]]
    net=(-netdev "user,id=n0,restrict=on,guestfwd=tcp:10.0.2.100:18081-unix:$sockdir/client" -device e1000e,netdev=n0)
    ;;
  rebind) fixture=rebind_worker_thaw ;;
  external) fixture=external_worker_thaw ;;
  *) echo 'LIVE_TRANSPORT must be internal, external, footprint, portable, host or rebind' >&2; exit 2 ;;
esac
cc "${cflags[@]}" -Wall -Wextra -Werror -O2 -static "crates/usertest/$fixture.c" -o "$D/root/bin/$program"
sha256sum "$PEER_WORKER_BIN" "$D/root/bin/jcode" > "$D/worker.sha256"
dirs=(bin workspace usr lib64)
[[ ! -d $D/root/tmp ]] || dirs+=(tmp)
tar --format=ustar -C "$D/root" -cf "$D/root.tar" "${dirs[@]}"
truncate -s $(( $(stat -c %s "$D/root.tar") + 64*1024*1024 )) "$D/nvme.img"
dd if="$D/root.tar" of="$D/nvme.img" bs=512 seek=100 conv=notrunc status=none
check_inputs=(python3 scripts/check-live-worker-inputs.py "$D" "$efi_sha" "$worker_sha")
"${check_inputs[@]}" | tee "$D/staging.log"
check_efi() {
  [[ $(sha256sum < "$D/esp/EFI/BOOT/BOOTX64.EFI" | cut -d' ' -f1) == "$efi_sha" ]] || {
    echo 'live-worker: EFI changed across guest boots' >&2; exit 1;
  }
}
if [[ -f /usr/share/edk2/x64/OVMF_CODE.4m.fd ]]; then
  code=/usr/share/edk2/x64/OVMF_CODE.4m.fd; vars=/usr/share/edk2/x64/OVMF_VARS.4m.fd
else
  code=/usr/share/OVMF/OVMF_CODE_4M.fd; vars=/usr/share/OVMF/OVMF_VARS_4M.fd
fi
if [[ ${LIVE_TRANSPORT:-internal} == portable ]]; then
  python3 scripts/ovmf-set-var.py "$vars" "$D/vars.fd" RkSnapKey \
    5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13 3 "$(printf 'a5%.0s' {1..32})"
elif [[ ${LIVE_TRANSPORT:-internal} == host ]]; then
  # The very same image must refuse unprovisioned firmware before handoff.
  cp "$vars" "$D/absent.fd"
  missing_rc=0
  timeout 30 qemu-system-x86_64 -machine "$machine" "${iommu[@]}" -enable-kvm -cpu host -m 1G \
    -nic none -nographic -serial stdio -monitor none \
    -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$D/absent.fd" \
    -drive format=raw,file=fat:rw:"$D/esp" -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -no-reboot > "$D/missing-quota.log" 2>&1 || missing_rc=$?
  if [[ $missing_rc != 35 ]] || ! python3 scripts/check-live-worker-boot.py refused "$D/missing-quota.log"; then
    tail -20 "$D/missing-quota.log" >&2
    exit 1
  fi
  # 512 MiB, little-endian bytes. Host probe builds reject missing quotas.
  python3 scripts/ovmf-set-var.py "$vars" "$D/vars.fd" RkMemMax \
    5a1d0c3e-7b2f-4e8a-9c61-2f4b8d0e7a13 3 0000002000000000
else
  cp "$vars" "$D/vars.fd"
fi
sha256sum "$D/esp/EFI/BOOT/BOOTX64.EFI" "$D/root.tar" "$code" "$vars" > "$D/inputs.sha256"
# The guest's writable pflash can differ from its template before boot and
# can change again during boot. Keep those identities distinct.
(cd "$D" && sha256sum vars.fd > firmware-vars.before-boot.sha256)
check_efi
rc=0
scripts/stall-run.sh 90 "$D/serial.log" timeout 240 qemu-system-x86_64 -machine "$machine" "${iommu[@]}" -enable-kvm -cpu host -smp "${LIVE_SMP:-1}" -m "${PEER_RAM:-$ram}" "${net[@]}" -nographic -serial stdio -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$code" -drive if=pflash,format=raw,file="$D/vars.fd" \
  -drive format=raw,file=fat:rw:"$D/esp" -drive file="$D/nvme.img",format=raw,if=none,id=nvm -device nvme,serial=rustkernel,drive=nvm \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04 -no-reboot || rc=$?
[[ $rc == 33 ]] || { tail -40 "$D/serial.log"; exit 1; }
check_efi
"${check_inputs[@]}" | tee "$D/staging.after" | cmp - "$D/staging.log"
if [[ ${LIVE_FORM_LEAF:-0} == 1 ]]; then grep -F "Form handback: SysV probe passed" "$D/serial.log"; fi
if [[ $program == snap_host_worker ]]; then
  python3 scripts/check-live-worker-boot.py protected "$D/serial.log"
  python3 scripts/check-dma-ledger.py "$D/serial.log" --backend VT-d
  wait "$client" || { cat "$D/host.log"; exit 1; }
  python3 scripts/live-worker-host.py --check "$D/host.log" "$D/serial.log"
  cat "$D/host.log"
fi
if [[ ${LIVE_TRANSPORT:-internal} == portable ]]; then
  grep -Fq 'snapshot host key: Firmware' "$D/serial.log"
  grep -Fxq PORTABLE-PASS <(tr -d '\r' < "$D/serial.log")
  if [[ ${REQUIRE_PORTABLE_IMPORT:-1} == 1 ]]; then
    python3 scripts/check-warm-worker-portable.py "$D/serial.log"
  elif [[ ${REQUIRE_PORTABLE_IMPORT} == 0 ]]; then
    echo 'Diagnostic run only: export/import success not required.'
  else
    echo 'REQUIRE_PORTABLE_IMPORT must be 0 or 1' >&2; exit 2
  fi
elif [[ ${LIVE_TRANSPORT:-internal} == footprint ]]; then
  python3 scripts/check-worker-footprint.py "$D/serial.log"
elif [[ $fixture == rebind_worker_thaw ]]; then
  expected=(REBIND-REAP)
  if [[ ${LIVE_TRANSPORT:-internal} == host ]]; then expected+=(REBIND-SCM-STALE-REFUSED); fi
  diff -u <(printf '%s\n' "${expected[@]}" REBIND-REFUSED-PIPES-INTACT REBIND-PASS) <(tr -d '\r' < "$D/serial.log" | grep '^REBIND-')
elif [[ $fixture == external_worker_thaw ]]; then
  diff -u <(printf '%s\n' EXT-RPC-1 EXT-THAW-EOF-EPIPE EXT-RESTORED-WORKER-EXIT-0 EXT-RPC-2 EXT-PASS) <(tr -d '\r' < "$D/serial.log" | grep '^EXT-')
else
  python3 scripts/check-live-worker-thaw.py "$D/serial.log"
fi
