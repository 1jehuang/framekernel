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

/// One reference-count transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefOp {
    /// A new PTE (or fork alias) maps the frame.
    Inc,
    /// A PTE was removed (after its shootdown) or the owner released.
    Dec,
}

/// Outcome of a valid transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefStep {
    /// Frame stays live with this many references.
    Keep(u32),
    /// Last reference gone: the frame must return to the allocator.
    Free,
}

/// A transition that must be refused (never panics, never wraps).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefErr {
    /// The frame is not tracked (never shared, already freed, or forged).
    Untracked,
    /// Inc at `u32::MAX`.
    Saturated,
}

/// Pure transition from `count` (`0` = untracked).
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

/// Fixed-capacity map: frame address -> reference count (> 0).
pub(crate) struct RefTable<const N: usize> {
    /// 0 = empty slot (frame 0 is never handed out).
    addrs: [u64; N],
    counts: [u32; N],
    len: usize,
}

impl<const N: usize> RefTable<N> {
    pub(crate) const fn new() -> Self {
        Self {
            addrs: [0; N],
            counts: [0; N],
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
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
            if self.addrs[i] == addr {
                return Some(i);
            }
            if self.addrs[i] == 0 {
                return None;
            }
            i = (i + 1) % N;
            probes += 1;
        }
        None
    }

    /// Current count (0 if untracked).
    pub(crate) fn count(&self, addr: u64) -> u32 {
        self.find(addr).map_or(0, |i| self.counts[i])
    }

    /// Start tracking `addr` with one (owner) reference. Fails if it is
    /// already tracked, is 0, or the table is at its load limit (3/4).
    pub(crate) fn register(&mut self, addr: u64) -> bool {
        if addr == 0 || self.len >= N - N / 4 || self.find(addr).is_some() {
            return false;
        }
        let mut i = Self::home(addr);
        while self.addrs[i] != 0 {
            i = (i + 1) % N;
        }
        self.addrs[i] = addr;
        self.counts[i] = 1;
        self.len += 1;
        true
    }

    /// Apply `op` to `addr`. On `Free` the entry is removed.
    pub(crate) fn apply(&mut self, addr: u64, op: RefOp) -> Result<RefStep, RefErr> {
        let Some(i) = self.find(addr) else {
            return Err(RefErr::Untracked);
        };
        let r = step(self.counts[i], op)?;
        match r {
            RefStep::Keep(c) => self.counts[i] = c,
            RefStep::Free => self.remove_slot(i),
        }
        Ok(r)
    }

    /// Backward-shift deletion: keeps every remaining key reachable from its
    /// home slot without tombstones.
    fn remove_slot(&mut self, mut hole: usize) {
        self.addrs[hole] = 0;
        self.counts[hole] = 0;
        self.len -= 1;
        let mut j = (hole + 1) % N;
        let mut probes = 0;
        while probes < N && self.addrs[j] != 0 {
            let h = Self::home(self.addrs[j]);
            // Move `j` into the hole unless its home lies cyclically in
            // (hole, j], where it is still reachable.
            let reachable = if hole <= j {
                hole < h && h <= j
            } else {
                hole < h || h <= j
            };
            if !reachable {
                self.addrs[hole] = self.addrs[j];
                self.counts[hole] = self.counts[j];
                self.addrs[j] = 0;
                self.counts[j] = 0;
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
