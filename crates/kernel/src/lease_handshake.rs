//! THREAD-SMP step 4: the lease reclaim handshake (pure protocol).
//!
//! One [`Lease`] per CPU. `linux_abi::tasks::lease` drives it, and
//! `modelcheck::kernel_lease` runs this same file under Shuttle against a
//! reclaimer that frees the address space. Atomics are named only through
//! `super::sync`.
//!
//! * The lessee publishes the lease ([`Lease::publish`]) under the owner's
//!   dock, so a reclaimer (which holds that dock or finds the process
//!   parked) cannot miss it.
//! * A reclaimer holding `SCHED` calls [`Lease::request`] and then waits
//!   for [`Lease::settled`] before freeing the root.
//! * The lessee hands back through [`Lease::merge_step`]. It never blocks
//!   on a lock: with `want` set it deposits the image (no lock), otherwise
//!   it only tries the ordinary locked path. It calls [`Lease::left`] only
//!   after it is off the leased root.
//!
//! Properties (model-checked): no CPU is on a root after its reclaimer
//! starts freeing it, a deposited image is never lost, and nothing
//! deadlocks.

use super::sync::{AtomicBool, AtomicU64, Ordering, shim_const_fn};

/// The handshake's decisions, Verus-proved against an any-CPU interleaving
/// model of this protocol (root `crates/kernel/verus/lease_step.rs`).
#[path = "lease_step.rs"]
pub mod step;
use step::{Plan, is_settled, merge_plan, request_hits};

/// Per-CPU lease handshake state.
pub struct Lease {
    /// pid of the leased thread (0: none). Stays set until the hand-back.
    pub pid: AtomicU64,
    /// Root (pml4) this CPU may still be on (0: none), and its pid.
    pub held: AtomicU64,
    pub held_pid: AtomicU64,
    /// A reclaimer waits for this lease: hand the image to the slot.
    pub want: AtomicBool,
}

/// Result of one [`Lease::merge_step`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Merge {
    /// No lease on this CPU.
    None,
    /// Handed back to a reclaimer through the slot.
    Slot,
    /// Handed back through the locked path.
    Locked,
    /// Neither yet: answer shootdowns and call again.
    Retry,
}

impl Lease {
    shim_const_fn! {
    pub fn new() -> Self {
        Self {
            pid: AtomicU64::new(0),
            held: AtomicU64::new(0),
            held_pid: AtomicU64::new(0),
            want: AtomicBool::new(false),
        }
    }
    }

    /// Lessee: the lease of `pid` on root `pml4` starts (under the owner's
    /// dock, after the run-queue section).
    pub fn publish(&self, pid: u64, pml4: u64) {
        self.held_pid.store(pid, Ordering::Relaxed);
        self.held.store(pml4, Ordering::Release);
        self.pid.store(pid, Ordering::Release);
    }

    /// Leased pid, 0 for none.
    pub fn leased(&self) -> u64 {
        self.pid.load(Ordering::Acquire)
    }

    /// Lessee: one hand-back attempt. `deposit` stores the image for the
    /// reclaimer. `locked` tries the ordinary path without blocking and
    /// returns true if it handed the image back.
    pub fn merge_step(&self, deposit: impl FnOnce(), locked: impl FnOnce() -> bool) -> Merge {
        let pid = self.pid.load(Ordering::Acquire);
        let want = pid != 0 && self.want.load(Ordering::Acquire);
        match merge_plan(pid, want) {
            Plan::Nothing => Merge::None,
            Plan::Deposit => {
                deposit();
                self.pid.store(0, Ordering::Release);
                Merge::Slot
            }
            Plan::TryLocked if locked() => {
                self.pid.store(0, Ordering::Release);
                Merge::Locked
            }
            Plan::TryLocked => Merge::Retry,
        }
    }

    /// Lessee: back on the kernel root (after leaving the leased one).
    pub fn left(&self) {
        self.held.store(0, Ordering::Release);
    }

    /// Reclaimer (`SCHED` held): flag this CPU if it may be on `pml4` for
    /// `pid`. True if the caller must wait for [`Lease::settled`].
    pub fn request(&self, pml4: u64, pid: u64) -> bool {
        let held = self.held.load(Ordering::Acquire);
        if request_hits(held, self.held_pid.load(Ordering::Relaxed), pml4, pid) {
            self.want.store(true, Ordering::Release);
            return true;
        }
        false
    }

    /// Reclaimer: the CPU has left `pml4` (any deposit is visible).
    pub fn settled(&self, pml4: u64) -> bool {
        is_settled(self.held.load(Ordering::Acquire), pml4)
    }

    /// Reclaimer: done with this CPU (then take the slot).
    pub fn finish(&self) {
        self.want.store(false, Ordering::Release);
    }
}

impl Default for Lease {
    fn default() -> Self {
        Self::new()
    }
}
