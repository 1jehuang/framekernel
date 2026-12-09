#!/usr/bin/env bash
# Exercise one owned boot-test byte, never a tenant mapping. Only instrument the archive.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/remote-revoke.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
git -C "$root" archive HEAD | tar -xC "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path

def replace(file, anchor, text):
    p = Path('crates/hal/src') / file
    s = p.read_text()
    assert s.count(anchor) == 1, anchor
    p.write_text(s.replace(anchor, text))

# Observe the actual production responder cell, not a simulated ACK or a round count.
replace('tlb.rs', 'static KERNEL_ROOT:', '''pub(crate) fn fixture_ack() -> u64 { GEN.acked(0) }
static KERNEL_ROOT:''')
normal_wake = 'asm!("sti", "hlt", "cli", options(nomem, nostack));\n            }\n'
replace('smp.rs', normal_wake, normal_wake + '            if index == 1 { crate::uaccess::remote_revoke_step(); }\n')
anchor = 'pub(crate) fn selftest()'
replace('uaccess.rs', anchor, '''pub(crate) fn remote_revoke_step() {
    use core::sync::atomic::Ordering::{Acquire, Release};
    use crate::paging::{self, PageFlags};
    if REMOTE_PHASE.load(Acquire) != 1 { return; }
    assert_eq!(paging::active_pml4(), crate::tlb::kernel_root());
    assert!(paging::protect_4k_stale(USER_MIN + 0x1234_5000, PageFlags::USER_RO));
    REMOTE_PHASE.store(2, Release);
    let before = crate::tlb::fixture_ack();
    let covered = paging::flush_stale(paging::active_pml4()).acked();
    REMOTE_PHASE.store(if covered && crate::tlb::fixture_ack() > before { 3 } else { 4 }, Release);
}
static REMOTE_PHASE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
''' + anchor)
start = '                    downgraded = paging::protect_4k_stale(addr, PageFlags::USER_RO);'
replace('uaccess.rs', start, '''                    assert_eq!(root, crate::tlb::kernel_root());
                    assert_eq!(crate::tlb::registered_cpus(), 2);
                    mm::write_frame(&frame, PAGE_SIZE as usize - 1, &[0xc6]).expect("seed last byte");
                    REMOTE_PHASE.store(1, core::sync::atomic::Ordering::Release);
                    crate::percpu::send_resched_ipi(1);
                    while REMOTE_PHASE.load(core::sync::atomic::Ordering::Acquire) == 1 {
                        core::hint::spin_loop();
                    }
                    downgraded = true;''')
replace('uaccess.rs', '        if !paging::flush_stale(root).acked()', '''        // Production polling responder is needed when the boot BSP has IF clear.
        while REMOTE_PHASE.load(core::sync::atomic::Ordering::Acquire) == 2 {
            crate::tlb::service_pending();
            core::hint::spin_loop();
        }
        if REMOTE_PHASE.load(core::sync::atomic::Ordering::Acquire) != 3 {
            return Err("remote revocation: no confirmed BSP ACK");
        }
        if copy_to_user(addr, &[0x19]) != Err(-EFAULT)''')
anchor = '        let mut boundary = [0x77; 2];'
replace('uaccess.rs', '        paging::map_4k_borrowed(addr, &frame, PageFlags::USER_RW)?;\n'+anchor,
'''        crate::kprintln!("remote revocation: CPU1 downgrade, CPU0 ACK, pinned and post-ACK EFAULT, payload unchanged");
        let last = addr + PAGE_SIZE - 1;
        if copy_to_user(last, &[0x18]) != Err(-EFAULT) || copy_from_user(last, &mut byte) != Ok(()) || byte != [0xc6] {
            return Err("remote revocation: protected last byte changed or became unreadable");
        }
        crate::kprintln!("remote revocation: last byte remained readable and unchanged after refused write");
        paging::map_4k_borrowed(addr, &frame, PageFlags::USER_RW)?;
        if copy_to_user(addr, &[0x31]) != Ok(()) || copy_from_user(addr, &mut byte) != Ok(()) || byte != [0x31] {
            return Err("remote revocation: write access not restored");
        }
        if copy_to_user(last, &[0x18]) != Ok(()) || copy_from_user(last, &mut byte) != Ok(()) || byte != [0x18] {
            return Err("remote revocation: last-byte write access not restored");
        }
        crate::kprintln!("remote revocation: last-byte write and readback passed after restoring USER_RW");
        crate::kprintln!("remote revocation: write and readback passed after restoring USER_RW");
        if REMOTE_PHASE.load(core::sync::atomic::Ordering::Acquire) == 3 { crate::exit_qemu(0x10); }
'''+anchor)
PY
unset CARGO_TARGET_DIR
export CARGO_NET_OFFLINE=true SMP=2 QEMU_EXTRA_ARGS='-nic none'
mkdir -p target
tar -cf target/dyn-rootfs.tar --files-from /dev/null
if ! timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1; then
    tail -60 target/serial.log >&2
    echo 'Remote revocation not verified. No passing ACK/data witness.' >&2
    exit 1
fi
grep -aF 'remote revocation: CPU1 downgrade, CPU0 ACK, pinned and post-ACK EFAULT, payload unchanged' target/serial.log
grep -aF 'remote revocation: write and readback passed after restoring USER_RW' target/serial.log
grep -aF 'remote revocation: last-byte write and readback passed after restoring USER_RW' target/serial.log
grep -aF 'remote revocation: last byte remained readable and unchanged after refused write' target/serial.log
