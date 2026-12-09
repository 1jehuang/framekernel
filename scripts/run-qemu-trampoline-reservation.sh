#!/usr/bin/env bash
# Boot once normally, then make firmware reject a second allocation of the page.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/ap-reservation.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
revision=$(git rev-parse --verify 'HEAD^{commit}')
printf 'Trampoline reservation clean source: %s\n' "$revision"
git archive "$revision" | tar -x -C "$tmp"
cd "$tmp"
unset CARGO_TARGET_DIR
export SMP=4 CARGO_NET_OFFLINE=true
mkdir -p target
tar -cf target/dyn-rootfs.tar --files-from /dev/null
run() { timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1; }
run || { tail -40 target/serial.log; exit 1; }
grep -aF '4/4 CPUs online' target/serial.log
cp crates/boot-uefi/src/uefi.rs target/original.rs
python3 - <<'PY'
from pathlib import Path
p = Path('crates/boot-uefi/src/uefi.rs')
s = p.read_text()
a = '    // SAFETY: boot services are live and the aligned physical-address in/out'
assert s.count(a) == 1
p.write_text(s.replace(a, '''    // SAFETY: test fixture owns a live physical-address in/out parameter.
    assert_eq!(unsafe { (bs.allocate_pages)(2, 1, 1, &mut trampoline) }, 0);
''' + a))
PY
rc=0; run || rc=$?
[[ $rc == 35 ]]
grep -aF 'UEFI handoff failed: cannot reserve AP trampoline page' target/serial.log
# Ask OVMF for EfiLoaderData at the correct address. Allocation succeeds,
# but this is not the loader-code reservation the handoff must observe.
python3 - <<'PY'
from pathlib import Path
s = Path('target/original.rs').read_text()
a = 'EFI_ALLOCATE_ADDRESS, EFI_LOADER_CODE, 1, &mut trampoline'
assert s.count(a) == 1
Path('crates/boot-uefi/src/uefi.rs').write_text(s.replace(a, 'EFI_ALLOCATE_ADDRESS, 2, 1, &mut trampoline'))
PY
rc=0; run || rc=$?
[[ $rc == 35 ]]
grep -aF 'UEFI handoff failed: final UEFI map does not confirm AP trampoline reservation' target/serial.log
