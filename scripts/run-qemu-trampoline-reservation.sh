#!/usr/bin/env bash
# Compare normal handoff with reservation refusal and wrong final map type.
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
evidence=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/trampoline-receipt.XXXXXXXX")
printf '%s\n' "$revision" >"$evidence/revision"
printf 'Trampoline boot logs: %s\n' "$evidence"
run() { timeout 300 scripts/run-qemu.sh >"$log" 2>&1; }
handoff_marker='[rust-kernel] snapshot host key:'
expect_refusal() {
    local rc=0
    run || rc=$?
    [[ $rc == 35 ]]
    grep -aF "UEFI handoff failed: $1" "$log"
    if grep -aFq "$handoff_marker" "$log"; then
        echo 'Refused boot also reported successful firmware handoff' >&2
        exit 1
    fi
}
log="$evidence/normal.log"
run || { tail -40 "$log"; exit 1; }
grep -aFq "$handoff_marker" "$log"
grep -aF '4/4 CPUs online' "$log"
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
log="$evidence/reservation-refused.log"
expect_refusal 'cannot reserve AP trampoline page'
# Keep the real OVMF allocation successful but perturb its returned address
# before validation. No code should use or jump to the substituted address.
python3 - <<'PY'
from pathlib import Path
s = Path('target/original.rs').read_text()
a = '    if status != 0 || trampoline != hal::smp::TRAMPOLINE_ADDR {'
assert s.count(a) == 1
Path('crates/boot-uefi/src/uefi.rs').write_text(s.replace(a, '''    assert_eq!(status, 0);
    assert_eq!(trampoline, hal::smp::TRAMPOLINE_ADDR);
    trampoline += 4096;
''' + a))
PY
log="$evidence/wrong-returned-address.log"
expect_refusal 'cannot reserve AP trampoline page'
# Ask OVMF for EfiLoaderData at the correct address. Allocation succeeds,
# but this is not the loader-code reservation the handoff must observe.
python3 - <<'PY'
from pathlib import Path
s = Path('target/original.rs').read_text()
a = 'EFI_ALLOCATE_ADDRESS, EFI_LOADER_CODE, 1, &mut trampoline'
assert s.count(a) == 1
Path('crates/boot-uefi/src/uefi.rs').write_text(s.replace(a, 'EFI_ALLOCATE_ADDRESS, 2, 1, &mut trampoline'))
PY
log="$evidence/wrong-map-type.log"
expect_refusal 'final UEFI map does not confirm AP trampoline reservation'
# Inject only the runtime attribute at the final-map ownership check, and
# only for the descriptor which otherwise proves the reservation. This is a
# simulated firmware input; OVMF's actual memory map is not modified.
python3 - <<'PY'
from pathlib import Path
s = Path('target/original.rs').read_text()
a = '            hal::boot::efi_loader_owns_page(\n                d.ty,\n                d.attribute,'
assert s.count(a) == 1
Path('crates/boot-uefi/src/uefi.rs').write_text(s.replace(a, '''            let originally_owned = hal::boot::efi_loader_owns_page(
                d.ty, d.attribute, d.physical_start, d.number_of_pages, trampoline,
            );
            if originally_owned { hal::kprintln!("[fixture] tagging confirmed trampoline reservation"); }
            hal::boot::efi_loader_owns_page(
                d.ty,
                if originally_owned { d.attribute | (1u64 << 63) } else { d.attribute },'''))
PY
log="$evidence/runtime-map-attribute.log"
expect_refusal 'final UEFI map does not confirm AP trampoline reservation'
grep -aF '[fixture] tagging confirmed trampoline reservation' "$log"
# A correct type, address, and attribute are insufficient without a page.
# Leave the firmware map intact; vary only the ownership predicate's input.
python3 - <<'PY'
from pathlib import Path
s = Path('target/original.rs').read_text()
start = s.index('            hal::boot::efi_loader_owns_page(')
end = s.index('\n            )', start)
call = s[start:end]
assert call.count('d.number_of_pages,') == 1
prefix = '''            let owned = hal::boot::efi_loader_owns_page(
                d.ty, d.attribute, d.physical_start, d.number_of_pages, trampoline,
            );
            if owned { hal::kprintln!("[fixture] empty confirmed trampoline span"); }
'''
Path('crates/boot-uefi/src/uefi.rs').write_text(s[:start] + prefix + call.replace(
    'd.number_of_pages,', 'if owned { 0 } else { d.number_of_pages },') + s[end:])
PY
log="$evidence/empty-reservation-span.log"
expect_refusal 'final UEFI map does not confirm AP trampoline reservation'
grep -aF '[fixture] empty confirmed trampoline span' "$log"
# Keep the real allocation and its map descriptor. Only the ownership query
# sees an interior byte instead of the page base; no jump target is changed.
python3 - <<'PY'
from pathlib import Path
s = Path('target/original.rs').read_text()
start = s.index('            hal::boot::efi_loader_owns_page(')
end = s.index('\n            )', start)
call = s[start:end]
assert call.count('trampoline,') == 1
Path('crates/boot-uefi/src/uefi.rs').write_text(s[:start] + call.replace(
    'trampoline,', 'trampoline + 1,') + s[end:])
PY
log="$evidence/unaligned-target.log"
expect_refusal 'final UEFI map does not confirm AP trampoline reservation'
