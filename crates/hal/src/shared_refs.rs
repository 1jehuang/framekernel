//! Map counts of shared read-only frames ([`crate::mm::SharedFrame`]).
//!
//! A shared frame is referenced by one owner token
//! ([`crate::mm::SharedOwner`], e.g. the kernel's shared page cache) plus one
//! reference per present `FLAG_SHARED` leaf in any page table. The frame
//! returns to the allocator only when the last reference goes, so a page
//! cache can drop an entry while tenants still map the frame, and a frame is
//! never freed while any PTE (on any CPU, after shootdown) can reach it.
//!
//! The state machine ([`step`]) and the table ([`RefTable`]) are pure and
//! allocation-free so Kani covers them without page tables. The table is a
//! fixed-capacity open-addressing map (linear probing, backward-shift
//! deletion, element loops only).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// One reference-count transition.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefOp {
    /// A new PTE (or fork alias) maps the frame.
    Inc,
    /// A PTE was removed (after its shootdown) or the owner released.
    Dec,
}

/// Outcome of a valid transition.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefStep {
    /// Frame stays live with this many references.
    Keep(u32),
    /// Last reference gone: the frame must return to the allocator.
    Free,
}

/// A transition that must be refused (never panics, never wraps).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefErr {
    /// The frame is not tracked (never shared, already freed, or forged).
    Untracked,
    /// Inc at `u32::MAX`.
    Saturated,
}

/// Pure transition from `count` (`0` = untracked).
///
/// Verified (Verus, FA-4 refcount conservation, any `count`): Inc adds
/// exactly one reference and Dec removes exactly one; an untracked (0) frame
/// is never revived; the count never wraps; `Free` is returned exactly when
/// the last reference goes, never while one remains.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        count == 0 ==> r == Err::<RefStep, RefErr>(RefErr::Untracked),
        op == RefOp::Inc && count == u32::MAX ==> r == Err::<RefStep, RefErr>(RefErr::Saturated),
        op == RefOp::Inc && 0 < count < u32::MAX ==> r == Ok::<RefStep, RefErr>(RefStep::Keep((count + 1) as u32)),
        op == RefOp::Dec && count == 1 ==> r == Ok::<RefStep, RefErr>(RefStep::Free),
        op == RefOp::Dec && count > 1 ==> r == Ok::<RefStep, RefErr>(RefStep::Keep((count - 1) as u32)),
        r == Ok::<RefStep, RefErr>(RefStep::Free) ==> op == RefOp::Dec && count == 1,
))]
#[inline]
pub(crate) const fn step(count: u32, op: RefOp) -> Result<RefStep, RefErr> {
    match op {
        RefOp::Inc => {
            if count == 0 {
                Err(RefErr::Untracked)
            } else if count == u32::MAX {
                Err(RefErr::Saturated)
            } else {
                Ok(RefStep::Keep(count + 1))
            }
        }
        RefOp::Dec => {
            if count == 0 {
                Err(RefErr::Untracked)
            } else if count == 1 {
                Ok(RefStep::Free)
            } else {
                Ok(RefStep::Keep(count - 1))
            }
        }
    }
}

/// Frames tracked at once. Beyond this `register` fails and callers fall
/// back to private (unshared) frames.
#[cfg(not(kani))]
pub(crate) const CAPACITY: usize = 1 << 17;
#[cfg(kani)]
pub(crate) const CAPACITY: usize = 4;

#[cfg_attr(verus_keep_ghost, verifier::external)]
#[derive(Clone, Copy)]
struct Slot {
    addr: u64,
    count: u32,
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
/// Fixed-capacity map: frame address -> reference count (> 0).
pub(crate) struct RefTable<const N: usize> {
    /// Address and count share one slot so a probe touches one cache line.
    /// `addr == 0` = empty slot (frame 0 is never handed out).
    slots: [Slot; N],
    len: usize,
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl<const N: usize> RefTable<N> {
    pub(crate) const fn new() -> Self {
        Self {
            slots: [Slot { addr: 0, count: 0 }; N],
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// References beyond one per tracked frame: mapping references still
    /// held by page-table leaves when every frame has exactly its owner.
    pub(crate) fn extra_refs(&self) -> u64 {
        self.slots
            .iter()
            .filter(|s| s.addr != 0)
            .map(|s| u64::from(s.count.saturating_sub(1)))
            .sum()
    }

    #[inline]
    fn home(addr: u64) -> usize {
        ((addr >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as usize % N
    }

    /// Slot holding `addr`, if tracked.
    fn find(&self, addr: u64) -> Option<usize> {
        if addr == 0 {
            return None;
        }
        let mut i = Self::home(addr);
        let mut probes = 0;
        while probes < N {
            if self.slots[i].addr == addr {
                return Some(i);
            }
            if self.slots[i].addr == 0 {
                return None;
            }
            i = (i + 1) % N;
            probes += 1;
        }
        None
    }

    /// Current count (0 if untracked).
    pub(crate) fn count(&self, addr: u64) -> u32 {
        self.find(addr).map_or(0, |i| self.slots[i].count)
    }

    /// Start tracking `addr` with one (owner) reference. Fails if it is
    /// already tracked, is 0, or the table is at its load limit (3/4).
    pub(crate) fn register(&mut self, addr: u64) -> bool {
        if addr == 0 || self.len >= N - N / 4 || self.find(addr).is_some() {
            return false;
        }
        let mut i = Self::home(addr);
        while self.slots[i].addr != 0 {
            i = (i + 1) % N;
        }
        self.slots[i] = Slot { addr, count: 1 };
        self.len += 1;
        true
    }

    /// Apply `op` to `addr`. On `Free` the entry is removed.
    pub(crate) fn apply(&mut self, addr: u64, op: RefOp) -> Result<RefStep, RefErr> {
        let Some(i) = self.find(addr) else {
            return Err(RefErr::Untracked);
        };
        let r = step(self.slots[i].count, op)?;
        match r {
            RefStep::Keep(c) => self.slots[i].count = c,
            RefStep::Free => self.remove_slot(i),
        }
        Ok(r)
    }

    /// Backward-shift deletion: keeps every remaining key reachable from its
    /// home slot without tombstones.
    fn remove_slot(&mut self, mut hole: usize) {
        self.slots[hole] = Slot { addr: 0, count: 0 };
        self.len -= 1;
        let mut j = (hole + 1) % N;
        let mut probes = 0;
        while probes < N && self.slots[j].addr != 0 {
            let h = Self::home(self.slots[j].addr);
            // Move `j` into the hole unless its home lies cyclically in
            // (hole, j], where it is still reachable.
            let reachable = if hole <= j {
                hole < h && h <= j
            } else {
                hole < h || h <= j
            };
            if !reachable {
                self.slots[hole] = self.slots[j];
                self.slots[j] = Slot { addr: 0, count: 0 };
                hole = j;
            }
            j = (j + 1) % N;
            probes += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_never_wraps_or_revives() {
        assert_eq!(step(0, RefOp::Inc), Err(RefErr::Untracked));
        assert_eq!(step(0, RefOp::Dec), Err(RefErr::Untracked));
        assert_eq!(step(u32::MAX, RefOp::Inc), Err(RefErr::Saturated));
        assert_eq!(step(1, RefOp::Dec), Ok(RefStep::Free));
        assert_eq!(step(2, RefOp::Dec), Ok(RefStep::Keep(1)));
        assert_eq!(step(1, RefOp::Inc), Ok(RefStep::Keep(2)));
    }

    #[test]
    fn table_lifecycle_and_double_release() {
        let mut t = RefTable::<8>::new();
        assert!(t.register(0x1000));
        assert!(!t.register(0x1000));
        assert!(!t.register(0));
        assert_eq!(t.apply(0x1000, RefOp::Inc), Ok(RefStep::Keep(2)));
        assert_eq!(t.apply(0x1000, RefOp::Dec), Ok(RefStep::Keep(1)));
        assert_eq!(t.apply(0x1000, RefOp::Dec), Ok(RefStep::Free));
        assert_eq!(t.apply(0x1000, RefOp::Dec), Err(RefErr::Untracked));
        assert_eq!(t.apply(0x1000, RefOp::Inc), Err(RefErr::Untracked));
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn load_limit_and_backward_shift_keep_every_key_reachable() {
        let mut t = RefTable::<16>::new();
        let mut live = std::vec::Vec::new();
        let mut a = 0x1000u64;
        while t.register(a) {
            live.push(a);
            a += 0x1000;
        }
        assert_eq!(live.len(), 12);
        // Remove in an interleaved order; every survivor must stay findable.
        for k in [3usize, 0, 7, 11, 5] {
            assert_eq!(t.apply(live[k], RefOp::Dec), Ok(RefStep::Free));
            live[k] = 0;
            for &x in live.iter().filter(|&&x| x != 0) {
                assert_eq!(t.count(x), 1, "lost {x:#x}");
            }
        }
        assert_eq!(t.len(), 7);
        assert!(t.register(0x100_0000));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// `step` for every count: never wraps or revives an untracked frame,
    /// Inc strictly increases, Dec strictly decreases, Free exactly at 1.
    #[kani::proof]
    fn prove_step_exact() {
        let c: u32 = kani::any();
        let op = if kani::any() { RefOp::Inc } else { RefOp::Dec };
        match (op, step(c, op)) {
            (_, Err(RefErr::Untracked)) => assert!(c == 0),
            (RefOp::Inc, Err(RefErr::Saturated)) => assert!(c == u32::MAX),
            (RefOp::Dec, Err(RefErr::Saturated)) => panic!("dec cannot saturate"),
            (RefOp::Inc, Ok(RefStep::Keep(n))) => assert!(c != 0 && n == c + 1),
            (RefOp::Inc, Ok(RefStep::Free)) => panic!("inc never frees"),
            (RefOp::Dec, Ok(RefStep::Keep(n))) => assert!(c > 1 && n == c - 1),
            (RefOp::Dec, Ok(RefStep::Free)) => assert!(c == 1),
        }
    }

    /// RefTable against a reference model over three distinct frames (among the
    /// first 16 pages, which by pigeonhole forces home-slot collisions in the
    /// 4-slot table) under any 4-op mix of register/Inc/Dec:
    /// counts always match the model, `Free` is returned exactly when the
    /// model's last reference goes (never while count > 0, never twice), an
    /// untracked frame is always refused, and every live key stays findable
    /// across backward-shift deletion.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_ref_table_matches_model() {
        let mut t = RefTable::<CAPACITY>::new();
        let addrs: [u64; 3] = [kani::any(), kani::any(), kani::any()];
        for a in addrs {
            kani::assume(a != 0 && a % 4096 == 0 && (a >> 12) < 16);
        }
        kani::assume(addrs[0] != addrs[1] && addrs[1] != addrs[2] && addrs[0] != addrs[2]);
        let mut model = [0u32; 3];
        // 4 ops reach: register two colliding keys, free one (backward shift),
        // then touch the survivor.
        for _ in 0..4 {
            let k = (kani::any::<u8>() % 3) as usize;
            match kani::any::<u8>() % 3 {
                0 => {
                    let live = model.iter().filter(|&&c| c > 0).count();
                    let ok = t.register(addrs[k]);
                    // Load limit for N=4 is 3 live entries.
                    assert_eq!(ok, model[k] == 0 && live < CAPACITY - CAPACITY / 4);
                    if ok {
                        model[k] = 1;
                    }
                }
                1 => {
                    let r = t.apply(addrs[k], RefOp::Inc);
                    if model[k] == 0 {
                        assert_eq!(r, Err(RefErr::Untracked));
                    } else {
                        model[k] += 1;
                        assert_eq!(r, Ok(RefStep::Keep(model[k])));
                    }
                }
                _ => {
                    let r = t.apply(addrs[k], RefOp::Dec);
                    match model[k] {
                        0 => assert_eq!(r, Err(RefErr::Untracked)),
                        1 => {
                            assert_eq!(r, Ok(RefStep::Free));
                            model[k] = 0;
                        }
                        c => {
                            model[k] = c - 1;
                            assert_eq!(r, Ok(RefStep::Keep(model[k])));
                        }
                    }
                }
            }
            for j in 0..3 {
                assert_eq!(t.count(addrs[j]), model[j]);
            }
            assert_eq!(t.len(), model.iter().filter(|&&c| c > 0).count());
        }
    }
}
