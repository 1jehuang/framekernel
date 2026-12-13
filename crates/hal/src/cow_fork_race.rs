//! Kani model: CoW write fault racing a concurrent fork (`paging::cow_fault`
//! vs `clone_user_pml4`).
//!
//! `cow_fault` observes a leaf and count under the root lock, then releases
//! it before installation. Installation makes the path private, rewalks the
//! current table, checks the word and rechecks sharing before in-place CAS.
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
/// `check_share` / `unshare`: the two install-time guards (mutant switches).
fn race(fork_at: [u8; 2], check_share: bool, unshare: bool) -> bool {
    let mut w = World {
        slot: [FRAME | FLAG_PRESENT | FLAG_USER | FLAG_COW | FLAG_COW_W, 0],
        sharers: [1, 0],
        root_table: 0,
        frame_refs: 1,
    };
    let forks = |w: &mut World, at: u8| {
        for f in fork_at {
            if f == at {
                w.fork();
            }
        }
    };
    // 0: before the fault's guarded observation.
    forks(&mut w, 0);
    let t = w.root_table;
    let e = w.slot[t];
    let shared = e & FLAG_COW != 0 && w.frame_refs > 1;
    let step = cow_break_step(e, shared);
    // 1: between observation and the locked install.
    forks(&mut w, 1);
    if let CowStep::InPlace(ne) = step {
        // `install` (lock held).
        if unshare {
            w.make_path_private();
        }
        let current = w.root_table;
        if w.slot[current] == e && (!check_share || w.frame_refs == 1) {
            w.slot[current] = ne;
        }
    }
    // A later fork may re-protect a writable leaf, masking a transient error.
    let immediately_safe = w.safe();
    forks(&mut w, 2);
    immediately_safe && w.safe()
}

#[cfg(test)]
#[test]
fn guarded_in_place_fork_schedules() {
    // 3 represents a fork outside the modeled interval.
    for a in 0..=3 {
        for b in 0..=3 {
            assert!(race([a, b], true, true));
        }
    }
    // One intervening fork leaves the old word unchanged. A second fork
    // after installation cannot excuse even transient writable sharing.
    assert!(!race([1, 2], false, true));
    assert!(!race([1, 2], true, false));
}

#[cfg(kani)]
#[kani::proof]
fn prove_cow_break_vs_fork_race() {
    assert!(race(kani::any(), true, true));
}

#[cfg(kani)]
#[kani::proof]
#[kani::should_panic]
fn mutant_cow_install_skips_share_recheck() {
    assert!(race(kani::any(), false, true));
}

#[cfg(kani)]
#[kani::proof]
#[kani::should_panic]
fn mutant_cow_install_skips_unshare() {
    assert!(race(kani::any(), true, false));
}
