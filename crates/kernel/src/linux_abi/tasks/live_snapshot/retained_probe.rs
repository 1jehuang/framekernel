//! Serial-only instrumentation for the dedicated single-vCPU QEMU image.
//! Fixed scratch keeps the census itself out of sampled heap/frame deltas.
use super::*;

struct Census {
    ids: [u64; 1024],
    owners: [u16; 1024],
    len: usize,
    baseline: usize,
    exhausted: bool,
}
static CENSUS: SpinLock<Census> = SpinLock::new(Census {
    ids: [0; 1024],
    owners: [0; 1024],
    len: 0,
    baseline: 0,
    exhausted: false,
});
impl Census {
    // Owner 0 means excluded (baseline, source or multiple frozen roots).
    fn observe(&mut self, owner: u16) {
        paging::retained_tables::visit_active_user_tables(|id| self.note(id, owner));
    }

    /// Record table `id` for `owner`; total (no index panic): a full census
    /// marks itself exhausted instead of asserting.
    fn note(&mut self, id: u64, owner: u16) {
        let len = self.len.min(self.ids.len());
        let seen = self.ids.iter().take(len).position(|&x| x == id);
        if let Some(o) = seen.and_then(|i| self.owners.get_mut(i)) {
            if *o != owner {
                *o = 0;
            }
        } else if let (Some(i), Some(o)) = (self.ids.get_mut(len), self.owners.get_mut(len)) {
            *i = id;
            *o = owner;
            self.len = len + 1;
        } else {
            self.exhausted = true;
        }
    }
}

pub(super) fn sample(store: &Store) {
    tree_sample(store);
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
        if table.entries.is_empty() {
            census.baseline = census.len;
        } else {
            census.exhausted = true;
        }
    }
    for (i, snap) in table.entries.values().enumerate() {
        paging::switch_pml4(snap.pml4);
        census.observe(i as u16 + 1);
        let phys = paging::translate(PAGE);
        paging::switch_pml4(active);
        if phys.is_some() && phys != current && !frozen.iter().take(exclusive).any(|f| *f == phys) {
            if let Some(slot) = frozen.get_mut(exclusive) {
                *slot = phys;
                exclusive += 1;
            }
        }
    }
    hal::kprintln!(
        "[retained] live={} frames={} witness={} tables={} cas={} heap_bytes={}",
        table.entries.len(),
        mm::frame_stats().0,
        exclusive,
        census
            .owners
            .iter()
            .take(census.len)
            .filter(|&&x| x != 0)
            .count(),
        crate::linux_abi::shared_ro_frames(),
        mm::heap_in_use()
    );
    if census.exhausted {
        // Fail loudly (checkers reject RETAIN-FAIL) instead of panicking.
        hal::kprintln!(
            "RETAIN-FAIL retained fixture census exhausted or baseline taken with live snapshots"
        );
    }
}

// One byte per possible PFN below 16 GiB, exclusively in this fixture EFI.
// Compare current identities, never PFNs saved across allocation lifetimes.
static MARKS: SpinLock<[u8; 1 << 22]> = SpinLock::new([0; 1 << 22]);
fn tree_sample(store: &Store) {
    const DATA: u8 = 1;
    const TABLE: u8 = 2;
    const LIVE: u8 = 4;
    const CACHE: u8 = 8;
    let sched = SCHED.lock();
    let table = store.snapshots.lock();
    if !table.entries.values().any(|s| !s.members.is_empty()) {
        return;
    }
    let active = paging::active_pml4();
    let mut marks = MARKS.lock();
    marks.fill(0);
    let mut complete = true;
    let mut mark = |id: u64, flag| {
        if let Some(slot) = marks.get_mut((id >> 12) as usize) {
            *slot |= flag;
        } else {
            complete = false;
        }
    };
    let mut roots = 0;
    let mut walked = true;
    let mut visit = |root: u64, frozen: bool| {
        if root != 0 && root != active {
            paging::switch_pml4(root);
        }
        walked &= paging::retained_tables::visit_active_user_frames(|id, table| {
            mark(
                id,
                if !frozen {
                    LIVE
                } else if table {
                    TABLE
                } else {
                    DATA
                },
            );
        });
        if root != 0 && root != active {
            paging::switch_pml4(active);
        }
    };
    for snap in table.entries.values() {
        for root in core::iter::once(snap.pml4).chain(snap.members.iter().map(|m| m.pml4)) {
            visit(root, true);
            roots += 1;
        }
    }
    visit(active, false);
    for task in sched.parked.values() {
        visit(task.proc.task.pml4, false);
    }
    for (owner, _) in crate::linux_abi::SHARED_RO_PAGES.lock().values() {
        mark(owner.frame().addr(), CACHE);
    }
    let (mut data, mut tables, mut live, mut cache, mut ambiguous) = (0, 0, 0, 0, 0);
    for &m in marks.iter().filter(|m| **m & (DATA | TABLE) != 0) {
        if m & CACHE != 0 {
            cache += 1;
        } else if m & LIVE != 0 {
            live += 1;
        } else if m == DATA {
            data += 1;
        } else if m == TABLE {
            tables += 1;
        } else {
            ambiguous += 1;
        }
    }
    let (mut zero, mut nonzero) = (0, 0);
    if complete && walked {
        for snap in table.entries.values() {
            for root in core::iter::once(snap.pml4).chain(snap.members.iter().map(|m| m.pml4)) {
                paging::switch_pml4(root);
                let (z, nz, ok) =
                    paging::retained_tables::count_zero_leaves(marks.as_mut_slice(), DATA);
                paging::switch_pml4(active);
                walked &= ok;
                zero += z;
                nonzero += nz;
            }
        }
    }
    hal::kprintln!(
        "[tree] roots={} data={} tables={} live={} cache={} ambiguous={} zero={} nonzero={} complete={}",
        roots,
        data,
        tables,
        live,
        cache,
        ambiguous,
        zero,
        nonzero,
        (complete && walked) as u8
    );
}
