#!/usr/bin/env bash
# Exercise two actual shared PTE clears, separated by one real shootdown.
set -euo pipefail
export GIT_NO_REPLACE_OBJECTS=1
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/leaf-retire.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
revision=$(git rev-parse --verify 'HEAD^{commit}')
printf 'Shared leaf retirement clean source: %s\n' "$revision"
git archive "$revision" | tar -x -C "$tmp"
tree=$(git rev-parse "$revision^{tree}")
python3 -I scripts/check-revision-tree.py "$tree" "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/paging.rs'); s = p.read_text()
a = '        crate::uaccess::selftest()?;'
assert s.count(a) == 1
p.write_text(s.replace(a, '''        crate::tlb::probe_pinned_failure(test_vaddr);
        let neighbor_va = test_vaddr + PAGE_SIZE;
        assert!(translate(neighbor_va).is_none());
        let neighbor = mm::alloc_frame_charged().unwrap().into_shm().unwrap();
        let neighbor_addr = neighbor.addr();
        neighbor.write_page(0, &[0x94; 4096]).unwrap();
        map_4k_shm(neighbor_va, &neighbor, PageFlags::KERNEL_RW).unwrap();
        let alias_va = neighbor_va + PAGE_SIZE;
        assert!(translate(alias_va).is_none());
        for deferred in [false, true] {
            let (live, freed) = mm::shared_frame_stats();
            let charge = mm::domain_stats(mm::current_domain()).0;
            let cache = mm::alloc_frame_charged().unwrap().into_shared().unwrap();
            let addr = cache.frame().addr();
            map_4k_shared(alias_va, cache.frame(), PageFlags::KERNEL_RO).unwrap();
            cache.release(); // Only the PTE owns the frame now.
            assert_eq!(translate(alias_va), Some(addr));
            assert_eq!(mm::shared_frame_stats(), (live + 1, freed));
            let marker = if deferred {
                let stale = unmap_4k_stale(alias_va).unwrap();
                let ack = flush_stale(stale.root());
                assert!(ack.acked());
                assert_eq!(mm::shared_frame_stats(), (live + 1, freed));
                retire_stale(stale, &ack)
            } else {
                unmap_4k_entry(alias_va)
            };
            assert!(matches!(marker, Some(Unmapped::Shared)));
            assert!(translate(alias_va).is_none());
            assert_eq!(mm::shared_frame_stats(), (live, freed + 1));
            assert_eq!(mm::domain_stats(mm::current_domain()).0, charge);
            let reused = mm::alloc_frame_charged().unwrap();
            assert_eq!(reused.addr(), addr);
            mm::dealloc_frame(reused);
        }
        crate::kprintln!("shared PTE: ordinary and deferred CAS returned markers and recycled final frames");
        map_4k_shm(alias_va, &neighbor, PageFlags::KERNEL_RO).unwrap();
        assert_eq!(translate(alias_va), Some(neighbor_addr));
        assert!(unmap_4k_entry(alias_va).is_none(), "ordinary SHM handle escaped");
        assert!(translate(alias_va).is_none());
        map_4k_shm(alias_va, &neighbor, PageFlags::KERNEL_RO).unwrap();
        neighbor.release();
        let alias_before = (mm::shared_frame_stats(), mm::domain_stats(mm::current_domain()));
        let alias = unmap_4k_stale(alias_va).unwrap();
        let alias_ack = flush_stale(alias.root());
        assert!(alias_ack.acked());
        assert!(retire_stale(alias, &alias_ack).is_none(), "deferred SHM handle escaped");
        crate::kprintln!("shared PTE: ordinary and deferred read-only SHM returned no cache handle");
        assert!(translate(alias_va).is_none());
        assert_eq!(translate(neighbor_va), Some(neighbor_addr));
        assert_eq!((mm::shared_frame_stats(), mm::domain_stats(mm::current_domain())), alias_before);
        crate::kprintln!("shared PTE alias: retiring one of two mappings preserved backing frame and charge");
        let live = mm::shared_frame_stats();
        let charge = mm::domain_stats(mm::current_domain()).0;
        let make_leaf = || {
            let owner = mm::alloc_frame_charged().unwrap().into_shm().unwrap();
            let addr = owner.addr();
            owner.write_page(0, &[0xa7; 4096]).unwrap();
            let mut observed = [0; 4096];
            owner.read_page(&mut observed);
            assert!(observed.iter().all(|&b| b == 0xa7), "missing shared page seed");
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
        let reused = reused.into_shm().unwrap();
        let mut observed = [0xff; 4096];
        reused.read_page(&mut observed);
        assert!(observed.iter().all(|&b| b == 0), "recycled shared data survived");
        reused.release();
        crate::kprintln!("shared PTE retirement: all 4096 seeded bytes cleared on same-frame reuse");
        let other_root = create_user_pml4().unwrap();
        let (foreign_test, kept_addr) = make_leaf();
        assert_ne!(foreign_test.root(), other_root);
        let before_foreign = (mm::shared_frame_stats(), mm::domain_stats(mm::current_domain()));
        let foreign_ack = flush_stale(other_root);
        assert!(foreign_ack.acked());
        assert!(retire_stale(foreign_test, &foreign_ack).is_none());
        assert_eq!((mm::shared_frame_stats(), mm::domain_stats(mm::current_domain())), before_foreign);
        let different = mm::alloc_frame_charged().unwrap();
        assert_ne!(different.addr(), kept_addr);
        mm::dealloc_frame(different);
        destroy_user_pml4(other_root).unwrap();
        crate::kprintln!("shared PTE retirement: newer ACK for different root retained frame and charge");
        let owner = mm::alloc_frame_charged().unwrap().into_shm().unwrap();
        let held_addr = owner.addr();
        owner.write_page(0, &[0x6b; 4096]).unwrap();
        map_4k_shm(test_vaddr, &owner, PageFlags::KERNEL_RW).unwrap();
        owner.release();
        use crate::percpu::PROBE;
        crate::tlb::probe_user_history(false);
        PROBE.store(1, Ordering::Release);
        crate::percpu::send_resched_ipi(1);
        while PROBE.load(Ordering::Acquire) != 2 { core::hint::spin_loop(); }
        let before_timeout = (mm::shared_frame_stats(), mm::domain_stats(mm::current_domain()));
        let stale = unmap_4k_stale(test_vaddr).unwrap();
        let failed = flush_stale(stale.root());
        assert!(!failed.acked() && crate::tlb::stale_possible());
        let _ = retire_stale(stale, &failed);
        assert_eq!((mm::shared_frame_stats(), mm::domain_stats(mm::current_domain())), before_timeout);
        assert!(translate(test_vaddr).is_none(), "timeout republished the retired leaf");
        let other = mm::alloc_frame_charged().unwrap();
        assert_ne!(other.addr(), held_addr);
        mm::dealloc_frame(other);
        PROBE.store(3, Ordering::Release);
        crate::tlb::probe_user_history(true);
        assert!(crate::tlb::flush_all_cpus() && !crate::tlb::stale_possible());
        assert_eq!((mm::shared_frame_stats(), mm::domain_stats(mm::current_domain())), before_timeout,
                   "global flush changed retained frame ownership or billing");
        assert!(translate(test_vaddr).is_none(), "global flush republished the retired leaf");
        crate::kprintln!("shared PTE timeout: software walk absent before and after global flush");
        let after_flush = mm::alloc_frame_charged().unwrap();
        assert_ne!(after_flush.addr(), held_addr);
        let replacement = after_flush.into_shm().unwrap();
        replacement.write_page(0, &[0xd3; 4096]).unwrap();
        map_4k_shm(test_vaddr, &replacement, PageFlags::KERNEL_RW).unwrap();
        assert_eq!(translate(test_vaddr), Some(replacement.addr()));
        replacement.release();
        PROBE.store(4, Ordering::Release);
        crate::percpu::send_resched_ipi(1);
        while PROBE.load(Ordering::Acquire) != 5 { core::hint::spin_loop(); }
        let fresh = unmap_4k_stale(test_vaddr).unwrap();
        let fresh_ack = flush_stale(fresh.root());
        assert!(fresh_ack.acked());
        assert!(retire_stale(fresh, &fresh_ack).is_none(), "last SHM handle escaped");
        assert_eq!(mm::shared_frame_stats(), (before_timeout.0.0, before_timeout.0.1 + 1));
        assert_eq!(mm::domain_stats(mm::current_domain()), before_timeout.1);
        crate::kprintln!("shared PTE replacement: AP1 checked both 4096-byte mappings at the same VA");
        crate::kprintln!("shared PTE timeout: retained frame still charged and not reissued after global flush");
        assert_eq!(translate(neighbor_va), Some(neighbor_addr));
        for i in 0..4096 {
            // The adjacent PTE still owns a reference and is never unmapped during the check.
            assert_eq!(unsafe { (neighbor_va as *const u8).add(i).read_volatile() }, 0x94);
        }
        let adjacent = unmap_4k_stale(neighbor_va).unwrap();
        let adjacent_ack = flush_stale(adjacent.root());
        assert!(adjacent_ack.acked());
        let before_release = mm::shared_frame_stats();
        let _ = retire_stale(adjacent, &adjacent_ack);
        assert_eq!(mm::shared_frame_stats(), (before_release.0 - 1, before_release.1 + 1));
        crate::kprintln!("shared PTE retirement: adjacent mapping preserved all 4096 bytes until its own retirement");
        crate::kprintln!("remote AP read live frame; missed shootdown retained frame and charge; full flush recovered");
        crate::kprintln!("shared PTE retirement: covered frame reused, later frame retained and charged");
''' + a))
p = Path('crates/hal/src/percpu.rs'); s = p.read_text()
a = '    NEED_RESCHED[me].store(true, Ordering::Release);'
assert s.count(a) == 1
p.write_text(s.replace(a, '''    let phase = PROBE.load(Ordering::Acquire);
    if me == 1 && matches!(phase, 1 | 4) {
        // SAFETY: BSP keeps the fixture mapping live until the release below;
        // this handler performs no access through it after the handshake.
        let expected = if phase == 1 { 0x6b } else { 0xd3 };
        for i in 0..4096 {
            let b = unsafe { (crate::phys::KERNEL_SCRATCH_BASE as *const u8).add(i).read_volatile() };
            assert_eq!(b, expected, "AP1 shared remap byte {i}");
        }
        PROBE.store(phase + 1, Ordering::Release);
        while PROBE.load(Ordering::Acquire) == 2 { core::hint::spin_loop(); }
    }
''' + a) + '\npub(crate) static PROBE: AtomicU32 = AtomicU32::new(0);\n')
# Keep every production retry, shorten only the deliberately blocked wait.
p = Path('crates/hal/src/tlb.rs'); s = p.read_text()
a = '    let ok = crate::tlb_ack::shootdown_rounds(&mut generation, &mut a, va, SPINS, TIMEOUT_RETRIES);'
assert s.count(a) == 1
p.write_text(s.replace(a, '''    let budget = if crate::percpu::PROBE.load(Ordering::Acquire) == 2 { 4096 } else { SPINS };
''' + a.replace('va, SPINS,', 'va, budget,')) + '''
pub(crate) fn probe_pinned_failure(va: u64) {
    assert!(!stale_possible());
    {
        let _busy = LOCK.lock();
        assert!(!pinned_usercopy(|| flush_page_scoped(va, false)));
    }
    assert!(stale_possible());
    assert!(flush_all_cpus_scoped(true) && stale_possible());
    assert!(flush_all_cpus() && !stale_possible());
    crate::kprintln!("pinned shootdown: only unrestricted recovery cleared stale state");
}
// CPU 1 is parked on the kernel root throughout the test. Temporarily
// model a CPU that has never entered a tenant. Restore its boot-probe history.
pub(crate) fn probe_user_history(restore: bool) {
    assert_eq!(USER_CPU[1].swap(restore, Ordering::SeqCst), !restore);
}
''')
PY
unset CARGO_TARGET_DIR; export SMP=4 CARGO_NET_OFFLINE=true
mkdir -p target; tar -cf target/dyn-rootfs.tar --files-from /dev/null
evidence=$(mktemp -d "${JCODE_SCRATCH_DIR:-${TMPDIR:-/tmp}}/leaf-retire-receipt.XXXXXXXX")
printf '%s\n' "$revision" >"$evidence/revision"
printf '%s\n' "$tree" >"$evidence/tree"
printf 'Shared leaf retirement evidence: %s\n' "$evidence"
log="$evidence/serial.log"
timeout 300 scripts/run-qemu.sh >"$log" 2>&1 || { tail -45 "$log"; exit 1; }
grep -aF 'pinned shootdown: only unrestricted recovery cleared stale state' "$log"
grep -aF '4/4 CPUs online' "$log"
grep -aF 'shared PTE: ordinary and deferred CAS returned markers and recycled final frames' "$log"
grep -aF 'shared PTE: ordinary and deferred read-only SHM returned no cache handle' "$log"
grep -aF 'shared PTE replacement: AP1 checked both 4096-byte mappings at the same VA' "$log"
grep -aF 'shared PTE retirement: all 4096 seeded bytes cleared on same-frame reuse' "$log"
grep -aF 'shared PTE retirement: newer ACK for different root retained frame and charge' "$log"
grep -aF 'shared PTE timeout: software walk absent before and after global flush' "$log"
grep -aF 'shared PTE timeout: retained frame still charged and not reissued after global flush' "$log"
grep -aF 'shared PTE alias: retiring one of two mappings preserved backing frame and charge' "$log"
grep -aF 'shared PTE retirement: adjacent mapping preserved all 4096 bytes until its own retirement' "$log"
grep -aF 'remote AP read live frame; missed shootdown retained frame and charge; full flush recovered' "$log"
grep -aF 'shared PTE retirement: covered frame reused, later frame retained and charged' "$log"
# Hash the raw transcript, not the subset printed by this wrapper. Relative
# paths allow an intact receipt directory to be copied and checked offline.
(cd "$evidence" && sha256sum revision tree serial.log > SHA256SUMS)
