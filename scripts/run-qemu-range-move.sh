#!/usr/bin/env bash
# Real AP holds a cached source translation past all move shootdown retries.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/range-move.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$root"
revision=$(git rev-parse --verify 'HEAD^{commit}')
printf 'Range move clean source: %s\n' "$revision"
git archive "$revision" | tar -x -C "$tmp"
cd "$tmp"
python3 - <<'PY'
from pathlib import Path
p = Path('crates/hal/src/paging.rs'); s = p.read_text()
a = '        crate::uaccess::selftest()?;'
assert s.count(a) == 1
p.write_text(s.replace(a, '''        use crate::percpu::{MOVE_ROOT, MOVE_PHASE, MOVE_VA};
        let parent = active_pml4();
        let root = create_user_pml4().unwrap();
        switch_pml4(root);
        let src = MOVE_VA;
        let dst = src + 0x4000;
        let owner = mm::alloc_frame_charged().unwrap().into_shm().unwrap();
        let addr = owner.addr();
        owner.write_page(0, &[0xb6]).unwrap();
        map_4k_shm(src, &owner, PageFlags::USER_RW).unwrap();
        owner.release();
        let other = mm::alloc_frame_charged().unwrap();
        let addr2 = other.addr();
        map_4k(src + 4096, other, PageFlags::USER_RW).unwrap();
        let stats = || (mm::shared_frame_stats(), mm::domain_stats(mm::current_domain()).0);
        let held = stats();
        MOVE_ROOT.store(root, Ordering::Release);
        MOVE_PHASE.store(1, Ordering::Release);
        crate::percpu::send_resched_ipi(1);
        while MOVE_PHASE.load(Ordering::Acquire) != 2 { core::hint::spin_loop(); }
        assert_eq!(move_range(src, dst, 2), Err("source invalidation not acknowledged"));
        assert_eq!((translate(src), translate(src+4096)), (Some(addr), Some(addr2)));
        assert_eq!((translate(dst), translate(dst+4096)), (None,None));
        assert_eq!(stats(), held);
        MOVE_PHASE.store(3, Ordering::Release);
        while MOVE_PHASE.load(Ordering::Acquire) != 4 { core::hint::spin_loop(); }
        move_range(src, dst, 2).unwrap();
        assert_eq!((translate(src), translate(src+4096)), (None,None));
        assert_eq!((translate(dst), translate(dst+4096)), (Some(addr), Some(addr2)));
        assert_eq!(stats(), held);
        assert!(unmap_4k_entry(dst).is_none()); // last shm reference released
        mm::dealloc_frame(unmap_4k(dst+4096).unwrap());
        assert_eq!(stats(), ((held.0.0-1,held.0.1+1),held.1-2));
        switch_pml4(parent);
        destroy_user_pml4(root).unwrap();
        crate::kprintln!("range move: AP cached source, timeout restored both leaves and charges, acknowledged retry transferred and freed both");
''' + a))
p = Path('crates/hal/src/percpu.rs'); s = p.read_text()
a = '    NEED_RESCHED[me].store(true, Ordering::Release);'
assert s.count(a) == 1
p.write_text(s.replace(a, '''    if me == 1 && MOVE_PHASE.load(Ordering::Acquire) == 1 {
        let parent = crate::paging::active_pml4();
        crate::paging::switch_pml4(MOVE_ROOT.load(Ordering::Acquire));
        let mut b = [0];
        crate::uaccess::copy_from_user(MOVE_VA, &mut b).unwrap();
        assert_eq!(b[0], 0xb6);
        MOVE_PHASE.store(2, Ordering::Release);
        while MOVE_PHASE.load(Ordering::Acquire) == 2 { core::hint::spin_loop(); }
        crate::paging::switch_pml4(parent);
        MOVE_PHASE.store(4, Ordering::Release);
    }
''' + a) + '''
pub(crate) const MOVE_VA: u64 = 0x90_0000_0000;
pub(crate) static MOVE_ROOT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
pub(crate) static MOVE_PHASE: AtomicU32 = AtomicU32::new(0);
''')
p = Path('crates/hal/src/tlb.rs'); s = p.read_text()
a = '    let mut ok = shootdown(&mut generation, &mut a, va, SPINS);'
assert s.count(a) == 1 and s.count('va, SPINS);') == 2
p.write_text(s.replace('va, SPINS);', 'va, budget);').replace('    let mut ok = shootdown(', '''    let budget = if crate::percpu::MOVE_PHASE.load(Ordering::Acquire) == 2 { 4096 } else { SPINS };
    let mut ok = shootdown('''))
PY
unset CARGO_TARGET_DIR; export SMP=4 CARGO_NET_OFFLINE=true
mkdir -p target; tar -cf target/dyn-rootfs.tar --files-from /dev/null
timeout 300 scripts/run-qemu.sh >target/serial.log 2>&1 || { tail -60 target/serial.log; exit 1; }
grep -aF '4/4 CPUs online' target/serial.log
grep -aF 'range move: AP cached source, timeout restored both leaves and charges, acknowledged retry transferred and freed both' target/serial.log
