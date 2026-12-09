//! Serial-only instrumentation for the dedicated single-vCPU QEMU image.
//! Fixed scratch keeps the census itself out of sampled heap/frame deltas.
use super::*;

struct Census {
    ids: [u64; 1024],
    owners: [u16; 1024],
    len: usize,
    baseline: usize,
}
static CENSUS: SpinLock<Census> = SpinLock::new(Census {
    ids: [0; 1024],
    owners: [0; 1024],
    len: 0,
    baseline: 0,
});
impl Census {
    // Owner 0 means excluded (baseline, source or multiple frozen roots).
    fn observe(&mut self, owner: u16) {
        paging::retained_tables::visit_active_user_tables(|id| {
            if let Some(i) = self.ids[..self.len].iter().position(|&x| x == id) {
                if self.owners[i] != owner {
                    self.owners[i] = 0;
                }
            } else {
                assert!(
                    self.len < self.ids.len(),
                    "retained fixture census exhausted"
                );
                self.ids[self.len] = id;
                self.owners[self.len] = owner;
                self.len += 1;
            }
        });
    }
}

pub(super) fn sample(store: &Store) {
    const PAGE: u64 = 0x00a0_0000_0000;
    let table = store.snapshots.lock();
    let active = paging::active_pml4();
    let current = paging::translate(PAGE);
    let mut frozen = [None; MAX_SNAPSHOTS];
    let mut exclusive = 0;
    let mut census = CENSUS.lock();
    census.len = census.baseline;
    census.observe(0);
    if census.baseline == 0 {
        assert!(table.entries.is_empty());
        census.baseline = census.len;
    }
    for (i, snap) in table.entries.values().enumerate() {
        paging::switch_pml4(snap.pml4);
        census.observe(i as u16 + 1);
        let phys = paging::translate(PAGE);
        paging::switch_pml4(active);
        if phys.is_some() && phys != current && !frozen[..exclusive].contains(&phys) {
            frozen[exclusive] = phys;
            exclusive += 1;
        }
    }
    hal::kprintln!(
        "[retained] live={} frames={} witness={} tables={} cas={} heap_bytes={}",
        table.entries.len(),
        mm::frame_stats().0,
        exclusive,
        census.owners[..census.len]
            .iter()
            .filter(|&&x| x != 0)
            .count(),
        crate::linux_abi::shared_ro_frames(),
        mm::heap_in_use()
    );
}
