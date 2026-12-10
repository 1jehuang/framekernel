//! Kani model: CoW write fault racing a concurrent fork (`paging::cow_fault`
//! vs `clone_user_pml4`).
//!
//! `cow_fault` reads the frame's share count and decides with the production
//! `cow_break_step` WITHOUT the page-table lock, then installs under
//! `pt_share_hw::lock(root)` only if (a) `make_path_private` succeeds and
//! (b) `leaf_slot(root, va)` is still the slot it read, then CASes the leaf.
//! Fork holds the same lock for `share_tree`, which shares the leaf TABLE
//! (not the frame refcount); `make_path_private` later copies a shared table
//! and `cowref::share`s every frame in it.
//!
//! Abstract state: two leaf tables (0 = original, 1 = private copy), each
//! with one slot for `va`, sharer counts, the root's current table, and the
//! frame's refcount. Lock-held sections are atomic steps. A fork can land
//! at any point of the fault (before the read, between read and install,
//! after install), up to two forks. Safety: no reachable leaf is hardware
//! writable while its table or its frame is shared.
//!
//! Axioms (not proved here): `pt_share_hw::lock` is mutual exclusion,
//! `make_path_private` copies a shared table and bumps each frame's count
//! (its own Kani/Verus proofs), CAS is atomic.

use crate::paging::{
    CowStep, FLAG_COW, FLAG_COW_W, FLAG_PRESENT, FLAG_USER, FLAG_WRITABLE, cow_break_step,
};

const FRAME: u64 = 0x5000;
const ADDR: u64 = 0x000F_FFFF_FFFF_F000;

#[derive(Clone, Copy)]
struct World {
    /// Leaf entry for `va` in tables 0 and 1.
    slot: [u64; 2],
    /// Address spaces linking each table (0: unused).
    sharers: [u8; 2],
    /// The faulting root's table for `va`.
    root_table: usize,
    /// `cowref` count of `FRAME`.
    frame_refs: u8,
}

impl World {
    /// `share_tree` under the lock: the child links the root's current
    /// table; private writable leaves are downgraded to CoW (already CoW
    /// leaves are left as they are, which is exactly what makes the race).
    fn fork(&mut self) {
        let t = self.root_table;
        self.sharers[t] += 1;
        let e = self.slot[t];
        if e & FLAG_WRITABLE != 0 {
            self.slot[t] = (e & !FLAG_WRITABLE) | FLAG_COW | FLAG_COW_W;
        }
    }

    /// `make_path_private` (lock held): copy a shared table into table 1,
    /// sharing its frame, and repoint the root.
    fn make_path_private(&mut self) {
        let t = self.root_table;
        if self.sharers[t] > 1 && t == 0 {
            self.slot[1] = self.slot[0];
            self.sharers[0] -= 1;
            self.sharers[1] = 1;
            self.root_table = 1;
            self.frame_refs += 1;
        }
    }

    fn safe(&self) -> bool {
        (0..2).all(|t| {
            let e = self.slot[t];
            let live = self.sharers[t] > 0;
            let w = e & (FLAG_PRESENT | FLAG_WRITABLE) == FLAG_PRESENT | FLAG_WRITABLE;
            let maps_frame = e & ADDR == FRAME;
            !(live && w && (self.sharers[t] > 1 || (maps_frame && self.frame_refs > 1)))
        })
    }
}

/// One CoW fault on `va`, with forks at nondeterministic points.
/// `check_slot` / `unshare`: the two install-time guards (mutant switches).
fn race(check_slot: bool, unshare: bool) {
    let mut w = World {
        slot: [FRAME | FLAG_PRESENT | FLAG_USER | FLAG_COW | FLAG_COW_W, 0],
        sharers: [1, 0],
        root_table: 0,
        frame_refs: 1,
    };
    let fork_at: [u8; 2] = [kani::any(), kani::any()];
    let mut forks = |w: &mut World, at: u8| {
        for f in fork_at {
            if f == at {
                w.fork();
            }
        }
    };
    // 0: before the fault's lockless read.
    forks(&mut w, 0);
    let t = w.root_table; // `leaf_slot(root, va)` captured by the fault
    let e = w.slot[t];
    let shared = e & FLAG_COW != 0 && w.frame_refs > 1;
    let step = cow_break_step(e, shared);
    // 1: between the lockless decision and the locked install.
    forks(&mut w, 1);
    if let CowStep::InPlace(ne) = step {
        // `install` (lock held).
        if unshare {
            w.make_path_private();
        }
        let slot_same = w.root_table == t;
        if (!check_slot || slot_same) && w.slot[t] == e {
            w.slot[t] = ne;
        }
    }
    // 2: after install.
    forks(&mut w, 2);
    assert!(w.safe());
}

/// A fork landing anywhere in a CoW fault never leaves a writable leaf on a
/// shared table or frame.
#[kani::proof]
fn prove_cow_break_vs_fork_race() {
    race(true, true);
}

/// Mutant: install without re-checking `leaf_slot` identity.
#[kani::proof]
#[kani::should_panic]
fn mutant_cow_install_skips_slot_check() {
    race(false, true);
}

/// Mutant: install without `make_path_private` (CAS into the shared table).
#[kani::proof]
#[kani::should_panic]
fn mutant_cow_install_skips_unshare() {
    race(true, false);
}
