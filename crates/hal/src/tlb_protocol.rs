//! The TLB shootdown and root-set protocols, generic over platform hooks.
//! Shared verbatim with `crates/modelcheck` (Loom/Shuttle) through
//! `super::sync`; production hooks live in `tlb.rs`.

use super::sync::{AtomicBool, AtomicU64, Ordering};

/// Roots each CPU may hold translations for since its last full flush
/// (PCID-tagged entries outlive a CR3 switch away). `0` = free slot.
pub const ROOT_SLOTS: usize = 4;

/// Initiator-side platform hooks. Production: [`X86`]. Kani: a CPU/TLB model.
pub trait Initiator {
    fn cpus(&self) -> usize;
    fn self_index(&self) -> usize;
    fn is_target(&self, cpu: usize) -> bool;
    fn local_flush(&mut self, va: u64);
    fn publish(&mut self, generation: u64);
    fn send_ipi(&mut self, cpu: usize);
    fn acked(&self, cpu: usize) -> u64;
    /// Spin hint while waiting (lets other CPUs run in the model).
    fn relax(&mut self);
}

/// Responder-side platform hooks (runs in the IPI handler).
pub trait Responder {
    fn read_gen(&self) -> u64;
    fn flush_all(&mut self);
    fn ack(&mut self, cpu: usize, generation: u64);
}

pub(crate) fn all_acked<A: Initiator>(a: &A, me: usize, g: u64) -> bool {
    let mut c = 0;
    while c < a.cpus() {
        // Verus (`crate::tlb_ack`): with `after_publish` acks, no CPU blocking
        // `g` means every target flushed after `g` was published, any CPU count.
        if crate::tlb_ack::blocks(c, me, a.is_target(c), a.acked(c), g) {
            return false;
        }
        c += 1;
    }
    true
}

/// Invalidate `va` on every CPU. `generation` is the initiator-serialized request
/// counter (the caller holds the shootdown lock). Returns `true` iff every
/// other target CPU flushed after the PTE change.
pub fn shootdown<A: Initiator>(generation: &mut u64, a: &mut A, va: u64, spins: u32) -> bool {
    a.local_flush(va);
    let me = a.self_index();
    let mut any = false;
    let mut c = 0;
    while c < a.cpus() {
        any |= c != me && a.is_target(c);
        c += 1;
    }
    if !any {
        return true;
    }
    *generation += 1;
    let g = *generation;
    a.publish(g);
    let mut c = 0;
    while c < a.cpus() {
        if c != me && a.is_target(c) {
            a.send_ipi(c);
        }
        c += 1;
    }
    let mut i = 0;
    while i < spins {
        if all_acked(a, me, g) {
            return true;
        }
        a.relax();
        i += 1;
    }
    all_acked(a, me, g)
}

/// Hooks for a CPU waiting to become the (single) shootdown initiator.
pub trait Waiter {
    /// Try to take the initiator lock.
    fn try_acquire(&mut self) -> bool;
    /// This CPU is inside a pinned usercopy (must never acknowledge).
    fn pinned(&self) -> bool;
    /// A request addressed to this CPU is not yet acknowledged.
    fn pending(&self) -> bool;
    /// Run [`respond`] for this CPU.
    fn answer(&mut self);
}

/// Outcome of one lock-wait step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wait {
    Acquired,
    Retry,
    /// Pinned and the lock is busy: give up (the caller leaks the old frame)
    /// rather than spin while the holder waits for this CPU's ack.
    GiveUp,
}

/// One step of the initiator lock wait. A pinned CPU never answers a request
/// (it may be mid-copy through the old translation); an unpinned one answers
/// requests addressed to it so two initiators never wait on each other.
pub fn acquire_step<W: Waiter>(w: &mut W) -> Wait {
    if w.try_acquire() {
        return Wait::Acquired;
    }
    if w.pinned() {
        return Wait::GiveUp;
    }
    if w.pending() {
        w.answer();
    }
    Wait::Retry
}

/// IPI handler body: flush everything, then acknowledge.
pub fn respond<R: Responder>(r: &mut R, cpu: usize) {
    let g = r.read_gen();
    r.flush_all();
    r.ack(cpu, crate::tlb_ack::after_publish(g));
}

/// Per-CPU root set protocol, shared by production ([`CpuRoots`]) and the
/// Kani model. Invariant (`prove_root_scope_skip_is_sound`): a CPU that may
/// cache translations of root `r` has `holds(r)`. `note` runs before the CR3
/// load (SeqCst), `prune` only right after a full local flush, and only on
/// the CPU itself (IPI context), so it may interrupt `note` at any step.
pub mod rootset {
    pub const SLOTS: usize = super::ROOT_SLOTS;
    const _: () = assert!(SLOTS == crate::rootset_plan::SLOTS);

    pub trait Slots {
        fn get(&self, i: usize) -> u64;
        fn cas_free(&mut self, i: usize, root: u64) -> bool;
        fn set(&mut self, i: usize, v: u64);
        fn ovf(&self) -> bool;
        fn set_ovf(&mut self, v: bool);
        fn last(&self) -> u64;
        fn set_last(&mut self, root: u64);
    }

    /// Record `root` before it is loaded into CR3.
    pub fn note<S: Slots>(s: &mut S, root: u64) {
        if root == 0 {
            return;
        }
        // First: a prune interrupting the rest of this keeps `last`.
        s.set_last(root);
        loop {
            let mut free = None;
            let mut i = 0;
            while i < SLOTS {
                let v = s.get(i);
                if v == root {
                    return;
                }
                if v == 0 && free.is_none() {
                    free = Some(i);
                }
                i += 1;
            }
            match free {
                Some(i) if s.cas_free(i, root) => return,
                // Raced with a prune on this CPU: rescan.
                Some(_) => continue,
                None => {
                    s.set_ovf(true);
                    return;
                }
            }
        }
    }

    /// After this CPU flushed every PCID: only the loaded root `cur` and a
    /// root being noted (`last`) can be cached from now on.
    ///
    /// A kept root never leaves its slot, even transiently: a remote
    /// [`holds`] scans the slots one at a time, so moving a kept root
    /// (e.g. clearing slot 1 after copying it to slot 0) lets a scan read the
    /// old slot 0 and the cleared slot 1 and skip a CPU running on that root
    /// (found by Loom, `crates/modelcheck/tests/loom_tlb.rs`). Order: clear
    /// the slots that are not kept, add a kept root that is missing, and
    /// only then drop the overflow flag.
    pub fn prune<S: Slots>(s: &mut S, cur: u64, kernel: u64) {
        // The writes are the Verus-proved plan (`crate::rootset_plan`,
        // scripts/verify-verus.sh): a slot holding a kept root is never
        // written, so kept roots never move; the overflow flag is dropped
        // last and only once both kept roots are present.
        let last = s.last();
        let mut snap = [0u64; SLOTS];
        let mut i = 0;
        while i < SLOTS {
            snap[i] = s.get(i);
            i += 1;
        }
        let (plan, clear_ovf) = crate::rootset_plan::prune_plan(snap, cur, last, kernel);
        let mut i = 0;
        while i < SLOTS {
            if let Some(v) = plan[i] {
                s.set(i, v);
            }
            i += 1;
        }
        if clear_ovf {
            s.set_ovf(false);
        }
    }

    /// May this CPU hold translations of `root`?
    pub fn holds<S: Slots>(s: &S, root: u64) -> bool {
        if s.ovf() {
            return true;
        }
        let mut i = 0;
        while i < SLOTS {
            if s.get(i) == root {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// One CPU's root set in shared atomics, with the production orderings.
pub struct RootCells<'a> {
    pub slots: &'a [AtomicU64; ROOT_SLOTS],
    pub ovf: &'a AtomicBool,
    pub last: &'a AtomicU64,
}

impl rootset::Slots for RootCells<'_> {
    fn get(&self, i: usize) -> u64 {
        self.slots[i].load(Ordering::SeqCst)
    }
    fn cas_free(&mut self, i: usize, root: u64) -> bool {
        self.slots[i]
            .compare_exchange(0, root, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
    fn set(&mut self, i: usize, v: u64) {
        self.slots[i].store(v, Ordering::SeqCst);
    }
    fn ovf(&self) -> bool {
        self.ovf.load(Ordering::SeqCst)
    }
    fn set_ovf(&mut self, v: bool) {
        self.ovf.store(v, Ordering::SeqCst);
    }
    fn last(&self) -> u64 {
        self.last.load(Ordering::SeqCst)
    }
    fn set_last(&mut self, root: u64) {
        self.last.store(root, Ordering::SeqCst);
    }
}

/// Request generation + per-CPU acknowledgements, with the production
/// orderings (publish/read SeqCst, ack Release, acked Acquire).
pub struct GenCells<'a> {
    pub req: &'a AtomicU64,
    pub ack: &'a [AtomicU64],
}

impl GenCells<'_> {
    #[inline]
    pub fn publish(&self, generation: u64) {
        self.req.store(generation, Ordering::SeqCst);
    }
    #[inline]
    pub fn read(&self) -> u64 {
        self.req.load(Ordering::SeqCst)
    }
    #[inline]
    pub fn ack(&self, cpu: usize, generation: u64) {
        self.ack[cpu].store(generation, Ordering::Release);
    }
    #[inline]
    pub fn acked(&self, cpu: usize) -> u64 {
        self.ack[cpu].load(Ordering::Acquire)
    }
    /// A request addressed to `cpu` is not yet acknowledged.
    #[inline]
    pub fn pending(&self, cpu: usize) -> bool {
        self.acked(cpu) < self.read()
    }
}
