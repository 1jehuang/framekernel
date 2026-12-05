//! Dirty tracking for `MAP_SHARED` file writeback in O(dirty pages).
//!
//! A file object's pages are mapped read-only unless the fault is a write;
//! a write fault records the page index here before mapping it writable.
//! Writeback then has to touch only the recorded pages, in this order:
//!
//! 1. [`DirtySet::take`]: remove the indices (the set is empty again, so a
//!    later write fault re-records its page);
//! 2. write-protect those pages in every mapper and wait for every CPU to
//!    acknowledge the TLB flush ([`Taken::protected`] demands the token);
//! 3. copy the pages into the file ([`Protected::pages`]).
//!
//! The order is the whole point: a store that lands between (1) and (2)
//! goes through a still-writable TLB entry without faulting, and is caught
//! only because the copy (3) comes after the protection (2). Copying before
//! protecting loses it: the page is clean, read-only, and never copied
//! again. [`model`] checks this for every interleaving (host test plus a
//! Kani harness), and the copy-before-protect mutant is killed.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// Pages of one object written since the last writeback.
#[derive(Default)]
pub struct DirtySet {
    set: BTreeSet<u64>,
}

/// Proof that every mapper's PTE for the taken pages is read-only and that
/// every CPU acknowledged the flush (no writable TLB entry survives).
/// Only the kernel's acked write-protect path constructs it.
pub struct WpAcked(());

impl WpAcked {
    /// The caller has write-protected the pages in every address space that
    /// maps the object and received every CPU's shootdown acknowledgement.
    pub(crate) fn after_acked_flush() -> Self {
        WpAcked(())
    }
}

/// Step 1 done: indices removed from the set, not yet protected.
#[must_use = "protect, then copy, or the pages' writes are lost"]
pub struct Taken {
    pages: Vec<u64>,
}

/// Step 2 done: safe to copy.
pub struct Protected {
    pages: Vec<u64>,
}

impl DirtySet {
    pub const fn new() -> Self {
        Self {
            set: BTreeSet::new(),
        }
    }

    /// A write fault on page `index`: record it before mapping it writable.
    pub fn mark(&mut self, index: u64) {
        self.set.insert(index);
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    /// The recorded indices, left recorded (snapshot copy). O(dirty).
    pub fn indices(&self) -> Vec<u64> {
        self.set.iter().copied().collect()
    }

    /// Pages truncated away need no writeback.
    pub fn forget_from(&mut self, first: u64) {
        let _ = self.set.split_off(&first);
    }

    /// Step 1: take every recorded index. O(dirty).
    pub fn take(&mut self) -> Taken {
        Taken {
            pages: core::mem::take(&mut self.set).into_iter().collect(),
        }
    }
}

impl Taken {
    /// The indices to write-protect.
    pub fn pages(&self) -> &[u64] {
        &self.pages
    }

    /// Step 2: the pages are protected everywhere and the flush acked.
    pub fn protected(self, _ack: WpAcked) -> Protected {
        Protected { pages: self.pages }
    }
}

impl Protected {
    /// Step 3: the indices to copy into the file.
    pub fn pages(&self) -> &[u64] {
        &self.pages
    }
}

/// One page, two mappers, all interleavings of stores and writeback steps.
pub mod model {
    /// Writeback ordering under test.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Order {
        /// take, protect (acked), copy: the real one.
        TakeProtectCopy,
        /// take, copy, protect: the mutant.
        TakeCopyProtect,
    }

    #[derive(Clone, Copy, Default, Debug)]
    pub struct Page {
        /// Version of the frame's bytes (each store bumps it).
        pub frame: u32,
        /// Version last copied to the file.
        pub file: u32,
        pub dirty: bool,
        /// Mapper `m` has a writable PTE or TLB entry.
        pub writable: [bool; 2],
        /// Writeback progress: 0 idle, then the 3 steps.
        pub wb: u8,
        /// Whether this writeback round took the page.
        pub taken: bool,
    }

    #[derive(Clone, Copy, Debug)]
    pub enum Op {
        Store(usize),
        Writeback,
    }

    impl Page {
        pub fn step(&mut self, op: Op, order: Order) {
            match op {
                Op::Store(m) => {
                    if !self.writable[m] {
                        // Write fault: record, then map writable.
                        self.dirty = true;
                        self.writable[m] = true;
                    }
                    self.frame += 1;
                }
                Op::Writeback => {
                    let (protect_at, copy_at) = match order {
                        Order::TakeProtectCopy => (2, 3),
                        Order::TakeCopyProtect => (3, 2),
                    };
                    self.wb += 1;
                    if self.wb == 1 {
                        self.taken = self.dirty;
                        self.dirty = false;
                    }
                    if self.wb == protect_at && self.taken {
                        self.writable = [false, false];
                    }
                    if self.wb == copy_at && self.taken {
                        self.file = self.frame;
                    }
                    if self.wb == 3 {
                        self.wb = 0;
                        self.taken = false;
                    }
                }
            }
        }

        /// No lost write: outside a writeback, every byte the file lacks is
        /// either recorded dirty, and every writable mapper is recorded too.
        pub fn no_lost_write(&self) -> bool {
            self.wb != 0
                || ((self.frame == self.file || self.dirty)
                    && (!self.writable.iter().any(|&w| w) || self.dirty))
        }
    }

    /// Run `ops`; `false` if the invariant broke at any idle point.
    pub fn run(ops: &[Op], order: Order) -> bool {
        let mut p = Page::default();
        for &op in ops {
            p.step(op, order);
            if !p.no_lost_write() {
                return false;
            }
        }
        true
    }

    #[cfg(kani)]
    #[kani::proof]
    #[kani::unwind(9)]
    fn no_lost_write_any_interleaving() {
        let mut p = Page::default();
        for _ in 0..8 {
            let op = match kani::any::<u8>() % 3 {
                0 => Op::Store(0),
                1 => Op::Store(1),
                _ => Op::Writeback,
            };
            p.step(op, Order::TakeProtectCopy);
            assert!(p.no_lost_write());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::model::{Op, Order, run};
    use super::*;

    fn all_seqs(len: usize, f: &mut impl FnMut(&[Op])) {
        let mut ops = Vec::with_capacity(len);
        fn go(ops: &mut Vec<Op>, left: usize, f: &mut impl FnMut(&[Op])) {
            f(ops);
            if left == 0 {
                return;
            }
            for op in [Op::Store(0), Op::Store(1), Op::Writeback] {
                ops.push(op);
                go(ops, left - 1, f);
                ops.pop();
            }
        }
        go(&mut ops, len, f);
    }

    #[test]
    fn take_protect_copy_never_loses_a_write() {
        let mut n = 0;
        all_seqs(10, &mut |ops| {
            n += 1;
            assert!(run(ops, Order::TakeProtectCopy), "{ops:?}");
        });
        assert!(n > 80_000);
    }

    #[test]
    fn copy_before_protect_loses_a_write() {
        let mut lost = None;
        all_seqs(6, &mut |ops| {
            if lost.is_none() && !run(ops, Order::TakeCopyProtect) {
                lost = Some(ops.to_vec());
            }
        });
        // e.g. Store(0), Writeback (take), Writeback (copy), Store(0)
        // through the stale writable entry, Writeback (protect): clean.
        assert!(lost.is_some(), "the mutant order must be caught");
    }

    #[test]
    fn writeback_touches_only_dirty_pages() {
        let mut d = DirtySet::new();
        for i in [7u64, 3, 7, 1_000_000] {
            d.mark(i);
        }
        let t = d.take();
        assert_eq!(t.pages(), &[3, 7, 1_000_000]);
        assert!(d.is_empty(), "take empties the set");
        d.mark(3);
        let p = t.protected(WpAcked::after_acked_flush());
        assert_eq!(p.pages().len(), 3, "O(dirty): 3 of a 1M-page object");
        assert_eq!(d.len(), 1, "a store after take is recorded for next time");
        d.mark(9);
        d.forget_from(5);
        assert_eq!(d.take().pages(), &[3]);
    }
}
