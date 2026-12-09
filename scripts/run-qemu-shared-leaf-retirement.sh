#!/usr/bin/env bash
# Exercise two actual shared PTE clears, separated by one real shootdown.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/leaf-retire.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"; git archive HEAD | tar -x -C "$tmp"; cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/paging.rs'); s = p.read_text()
a = '        crate::uaccess::selftest()?;'
assert s.count(a) == 1
p.write_text(s.replace(a, '''        let live = mm::shared_frame_stats();
        let charge = mm::domain_stats(mm::current_domain()).0;
        let make_leaf = || {
            let owner = mm::alloc_frame_charged().unwrap().into_shm().unwrap();
            let addr = owner.addr();
            map_4k_shm(test_vaddr, &owner, PageFlags::KERNEL_RW).unwrap();
            owner.release(); // the PTE now owns the only reference
            assert_eq!(translate(test_vaddr), Some(addr));
            let stale = unmap_4k_stale(test_vaddr).unwrap();
            assert!(translate(test_vaddr).is_none());
            (stale, addr)
        };
        let (first, first_addr) = make_leaf();
        let ack = flush_stale(first.root());
        assert!(ack.acked());
        let (later, later_addr) = make_leaf();
        assert_ne!(first_addr, later_addr);
        assert_eq!(mm::shared_frame_stats(), (live.0 + 2, live.1));
        let _ = retire_stale(later, &ack); // insufficient: must retain last ref
        assert_eq!(mm::shared_frame_stats(), (live.0 + 2, live.1), "older ack retired later leaf");
        let _ = retire_stale(first, &ack);
        assert_eq!(mm::shared_frame_stats(), (live.0 + 1, live.1 + 1));
        assert_eq!(mm::domain_stats(mm::current_domain()).0, charge + 1);
        let reused = mm::alloc_frame_charged().unwrap();
        assert_eq!(reused.addr(), first_addr);
        mm::dealloc_frame(reused);
        let owner = mm::alloc_frame_charged().unwrap().into_shm().unwrap();
        let held_addr = owner.addr();
        owner.write_page(0, &[0x6b]).unwrap();
        map_4k_shm(test_vaddr, &owner, PageFlags::KERNEL_RW).unwrap();
        owner.release();
        use crate::percpu::PROBE;
        PROBE.store(1, Ordering::Release);
        crate::percpu::send_resched_ipi(1);
        while PROBE.load(Ordering::Acquire) != 2 { core::hint::spin_loop(); }
        let before_timeout = (mm::shared_frame_stats(), mm::domain_stats(mm::current_domain()));
        let stale = unmap_4k_stale(test_vaddr).unwrap();
        let failed = flush_stale(stale.root());
        assert!(!failed.acked() && crate::tlb::stale_possible());
        let _ = retire_stale(stale, &failed);
        assert_eq!((mm::shared_frame_stats(), mm::domain_stats(mm::current_domain())), before_timeout);
        let other = mm::alloc_frame_charged().unwrap();
        assert_ne!(other.addr(), held_addr);
        mm::dealloc_frame(other);
        PROBE.store(3, Ordering::Release);
        assert!(crate::tlb::flush_all_cpus() && !crate::tlb::stale_possible());
        crate::kprintln!("remote AP read live frame; missed shootdown retained frame and charge; full flush recovered");
        crate::kprintln!("shared PTE retirement: covered frame reused, later frame retained and charged");
''' + a))
p = Path('crates/hal/src/percpu.rs'); s = p.read_text()
a = '    NEED_RESCHED[me].store(true, Ordering::Release);'
assert s.count(a) == 1
p.write_text(s.replace(a, '''    if me == 1 && PROBE.load(Ordering::Acquire) == 1 {
        let saved = crate::tlb::select_probe_root();
        // SAFETY: BSP keeps the fixture mapping live until the release below;
        // this handler performs no access through it after the handshake.
        let b = unsafe { (crate::phys::KERNEL_SCRATCH_BASE as *const u8).read_volatile() };
        assert_eq!(b, 0x6b);
        PROBE.store(2, Ordering::Release);
        while PROBE.load(Ordering::Acquire) == 2 { core::hint::spin_loop(); }
        crate::tlb::restore_probe_root(saved);
    }
''' + a) + '\npub(crate) static PROBE: AtomicU32 = AtomicU32::new(0);\n')
# Keep every production retry, shorten only the deliberately blocked wait.
p = Path('crates/hal/src/tlb.rs'); s = p.read_text()
a = '    let mut ok = shootdown(&mut generation, &mut a, va, SPINS);'
assert s.count(a) == 1 and s.count('va, SPINS);') == 2
p.write_text(s.replace('va, SPINS);', 'va, budget);').replace('    let mut ok = shootdown(', '''    let budget = if crate::percpu::PROBE.load(Ordering::Acquire) == 2 { 4096 } else { SPINS };
    let mut ok = shootdown(''') + '''
pub(crate) fn select_probe_root() -> u64 {
    let old: u64;
    // SAFETY: test runs in a masked ring-zero handler. Capture the interrupted root.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) old, options(nostack, preserves_flags)) };
    hw::adopt_kernel_root(kernel_root());
    old
}
pub(crate) fn restore_probe_root(old: u64) {
    // SAFETY: original CR3 of this interrupted CPU; its context remains live.
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) old, options(nostack, preserves_flags)) };
}
''')
PY
unset CARGO_TARGET_DIR; export SMP=4 CARGO_NET_OFFLINE=true
mkdir -p target; tar -cf target/dyn-rootfs.tar --files-from /dev/null
timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1 || { tail -45 target/serial.log; exit 1; }
grep -aF '4/4 CPUs online' target/serial.log
grep -aF 'remote AP read live frame; missed shootdown retained frame and charge; full flush recovered' target/serial.log
grep -aF 'shared PTE retirement: covered frame reused, later frame retained and charged' target/serial.log
