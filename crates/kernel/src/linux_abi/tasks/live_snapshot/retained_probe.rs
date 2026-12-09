//! Serial-only instrumentation for the dedicated single-vCPU QEMU image.
//! Only classify a physically witnessed page of the fixture's anonymous mapping.
use super::*;

pub(super) fn sample(store: &Store) {
    const PAGE: u64 = 0x00a0_0000_0000;
    let table = store.snapshots.lock();
    let active = paging::active_pml4();
    let current = paging::translate(PAGE);
    let mut frozen = [None; MAX_SNAPSHOTS];
    let mut exclusive = 0;
    for snap in table.entries.values() {
        paging::switch_pml4(snap.pml4);
        let phys = paging::translate(PAGE);
        paging::switch_pml4(active);
        if phys.is_some() && phys != current && !frozen[..exclusive].contains(&phys) {
            frozen[exclusive] = phys;
            exclusive += 1;
        }
    }
    hal::kprintln!(
        "[retained] live={} frames={} witness={} cas={} heap_bytes={}",
        table.entries.len(),
        mm::frame_stats().0,
        exclusive,
        crate::linux_abi::shared_ro_frames(),
        mm::heap_in_use()
    );
}
