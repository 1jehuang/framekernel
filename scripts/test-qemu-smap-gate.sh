#!/usr/bin/env bash
# Offline orchestration controls only; no real guest is launched.
set -euo pipefail
d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT
mkdir -p "$d/scripts" "$d/bin"
cp "$(dirname "$0")/run-qemu-smap.sh" "$d/scripts/"
cd "$d"
cat > scripts/run-qemu.sh <<'MOCK'
set -eu
[[ $QEMU_CPU == max,+smep,+smap && $QEMU_KVM == 0 ]]
mkdir -p target/esp/EFI/BOOT
printf image > target/esp/EFI/BOOT/BOOTX64.EFI
cat "$PWD/on"
MOCK
cat > bin/qemu-system-x86_64 <<'MOCK'
#!/usr/bin/env bash
case " $* " in
  *' -cpu max,+smep,-smap '*) cat "$PWD/off" ;;
  *' -cpu max,-smep,+smap '*) cat "$PWD/smap-only" ;;
  *) exit 2 ;;
esac
if [[ ${CHANGE_EFI:-0} == 1 ]]; then printf changed > target/esp/EFI/BOOT/BOOTX64.EFI; fi
exit "${GUEST_RC:-33}"
MOCK
chmod +x bin/qemu-system-x86_64
export PATH="$d/bin:$PATH"
fix='[rust-kernel] P0 usercopy fault fixup: protected/absent/partial-copy EFAULT passed'
prefix='[rust-kernel] P0 usercopy regression: RO/supervisor rejection + RW copy + cross-page EFAULT passed; smap='
reset_logs() {
  printf '%s\r\n' "$fix" "${prefix}on, stray user read faulted" > on
  printf '%s\r\n' "$fix" "${prefix}unsupported" > off
  cp on smap-only
}
reject() { if bash scripts/run-qemu-smap.sh > result 2>&1; then echo "unexpected pass: $1" >&2; exit 1; fi; }
reset_logs; bash scripts/run-qemu-smap.sh > result
cp off on; reject 'enabled arm unsupported'
reset_logs; cp on off; reject 'disabled arm enabled'
reset_logs; cp off smap-only; reject 'SMAP-only arm unsupported'
reset_logs; printf '%s\n' "${prefix}unsupported" >> off; reject 'duplicate receipt'
reset_logs; sed -i '/fault fixup/d' on; reject 'missing fault test'
reset_logs; printf '%s\n' '[rust-kernel] P0 usercopy fault fixup: FAILED' >> off; reject 'contradictory fault test'
reset_logs; printf 'serial collision %s\n' "$fix" >> smap-only; reject 'embedded fault verdict'
reset_logs; printf 'serial collision %s\n' "${prefix}unsupported" >> on; reject 'embedded contradictory SMAP verdict'
reset_logs; CHANGE_EFI=1 reject 'staged EFI changed'
reset_logs; GUEST_RC=35 reject 'guest failed after printing receipts'
echo 'PASS: offline SMAP gate controls'
