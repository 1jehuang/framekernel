//! Lock-free DMA/user exclusion per physical frame (P2.4 device quiesce).
//!
//! Invariant: no frame is ever both reachable by a device (DMA-pinned) and
//! mapped into a user address space. Snapshots, forks and thaws share only
//! user frames, so a device can never write a frame a snapshot captured, and
//! no DMA is "in flight" into snapshot state across freeze/thaw.
//!
//! Each frame has a 2-bit tag in a word array: `USER` (sticky: set by the
//! first user mapping) and `DMA` (set by the first `iommu::map_dma` pin).
//! Both are claimed with a single compare-exchange on the same word, so the
//! claims are linearizable: whichever lands first wins and the other refuses.
//! Tags are cleared only when the frame is freed (its exclusive owner gives
//! it back), so "once user-mapped, never DMA until freed" and vice versa.
//! The user-fault path takes no lock: one Acquire load plus (first map only)
//! one CAS.

use core::sync::atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering};

use crate::dmaguard_step::{DMA, PER_WORD, USER};

/// Outcome of a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The frame now carries (or already carried) the requested tag.
    Ok,
    /// The frame carries the conflicting tag: the caller must refuse.
    Conflict,
}

/// Tag operations on one word, shared by the global table and the proofs.
#[inline]
fn claim_in(word: &AtomicU64, shift: u64, want: u64, forbid: u64) -> Claim {
    let mut cur = word.load(Ordering::Acquire);
    loop {
        // Word value: Verus `dmaguard_step::claim_step` (never USER|DMA,
        // other frames untouched).
        let Some(next) = crate::dmaguard_step::claim_step(cur, shift, want, forbid) else {
            return Claim::Conflict;
        };
        if next == cur {
            return Claim::Ok;
        }
        match word.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Claim::Ok,
            Err(now) => cur = now,
        }
    }
}

#[inline]
fn clear_in(word: &AtomicU64, shift: u64) {
    // Clears exactly this frame's tag: Verus `dmaguard_step::clear_mask`.
    word.fetch_and(crate::dmaguard_step::clear_mask(shift), Ordering::Release);
}

static TABLE: AtomicPtr<AtomicU64> = AtomicPtr::new(core::ptr::null_mut());
static WORDS: AtomicUsize = AtomicUsize::new(0);
static BASE: AtomicU64 = AtomicU64::new(0);

/// Words needed to tag `frames` frames.
pub const fn words_for(frames: u64) -> usize {
    frames.div_ceil(PER_WORD) as usize
}

/// Install the zeroed tag table covering frames from `base` (once, at boot,
/// before any device is enabled or user page mapped). Returns false if a
/// table is empty, misaligned or another installer won the pointer CAS.
pub fn install(table: &'static [AtomicU64], base: u64) -> bool {
    publish(&TABLE, &BASE, &WORDS, table, base)
}

fn publish(
    ptr: &AtomicPtr<AtomicU64>,
    start: &AtomicU64,
    len: &AtomicUsize,
    table: &'static [AtomicU64],
    base: u64,
) -> bool {
    if table.is_empty() || base % crate::dmaguard_step::PAGE != 0 {
        return false;
    }
    if ptr
        .compare_exchange(
            core::ptr::null_mut(),
            table.as_ptr() as *mut AtomicU64,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return false;
    }
    // Only the pointer winner may set the base. Readers acquire the length
    // before consulting either field; zero remains the unpublished sentinel.
    start.store(base, Ordering::Relaxed);
    len.store(table.len(), Ordering::Release);
    true
}

#[cfg(test)]
#[test]
fn loser_cannot_rebase_pending_table() {
    static TAGS: [AtomicU64; 1] = [AtomicU64::new(0)];
    let ptr = AtomicPtr::new(core::ptr::null_mut());
    let start = AtomicU64::new(0);
    let len = AtomicUsize::new(0);
    let try_install = |table, base| publish(&ptr, &start, &len, table, base);
    assert!(!try_install(&[], 0));
    assert!(!try_install(&TAGS, 1));
    assert!(try_install(&TAGS, 4096));
    assert_eq!(len.load(Ordering::Acquire), 1);
    // Recreate a winner preempted immediately before publishing the length.
    len.store(0, Ordering::Relaxed);
    assert!(!try_install(&TAGS, 8192));
    assert_eq!(start.load(Ordering::Relaxed), 4096);
    assert_eq!(len.load(Ordering::Acquire), 0);
}

fn table() -> &'static [AtomicU64] {
    let n = WORDS.load(Ordering::Acquire);
    if n == 0 {
        return &[];
    }
    let p = TABLE.load(Ordering::Acquire);
    // SAFETY: `p`/`n` were published by `install` from a `&'static [AtomicU64]`
    // (WORDS is stored with Release after TABLE, and read here with Acquire),
    // so the slice is valid, shared-immutable (atomics) and lives forever.
    unsafe { core::slice::from_raw_parts(p, n) }
}

fn slot(addr: u64) -> Option<(&'static AtomicU64, u64)> {
    let t = table();
    // In-bounds word, even shift <= 62: Verus `dmaguard_step::slot_of`.
    let (i, s) = crate::dmaguard_step::slot_of(addr, BASE.load(Ordering::Relaxed), t.len())?;
    Some((&t[i], s))
}

/// Device grants must have a published tag, even before the first device
/// starts. The table is immutable after publication; dma_pin still performs
/// the atomic exclusion claim against concurrent user mappings.
pub(crate) fn covers_frame(addr: u64) -> bool {
    addr % crate::dmaguard_step::PAGE == 0 && slot(addr).is_some()
}

/// Refuse untracked user mappings, including before table publication:
/// an early untagged mapping could outlive boot and conflict with a later pin.
#[inline]
pub fn claim_user(addr: u64) -> Claim {
    match slot(addr) {
        Some((w, s)) => claim_in(w, s, USER, DMA),
        None => Claim::Conflict,
    }
}

/// Before granting `addr` to a device. Refuses user-mapped frames and, once
/// a table is installed, frames it does not cover.
pub fn claim_dma(addr: u64) -> Claim {
    match slot(addr) {
        Some((w, s)) => claim_in(w, s, DMA, USER),
        None if WORDS.load(Ordering::Acquire) == 0 => Claim::Ok,
        None => Claim::Conflict,
    }
}

/// The frame's exclusive owner freed it: forget both tags.
pub fn on_free(addr: u64) {
    if let Some((w, s)) = slot(addr) {
        clear_in(w, s);
    }
}

/// @proves_module:dmaguard (claim protocol; the one `unsafe` is the
/// install-once publication of a `&'static` slice, argued in its SAFETY note).
#[cfg(kani)]
mod proofs {
    use super::*;

    /// Both directions: over any interleaving of claim steps (each claim is
    /// one atomic CAS step, so interleavings of two CPUs are sequences) on
    /// any frame of a word, no frame ever holds both tags; a user claim
    /// after a successful DMA claim refuses, and a DMA claim after a
    /// successful user claim refuses, until the frame is freed.
    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_dma_user_exclusive_both_directions() {
        let w = AtomicU64::new(0);
        let f: u64 = kani::any();
        kani::assume(f < PER_WORD);
        let s = f * 2;
        let mut user = false;
        let mut dma = false;
        for _ in 0..4 {
            match kani::any::<u8>() % 3 {
                0 => {
                    let r = claim_in(&w, s, USER, DMA);
                    assert_eq!(r == Claim::Conflict, dma);
                    user |= r == Claim::Ok;
                }
                1 => {
                    let r = claim_in(&w, s, DMA, USER);
                    assert_eq!(r == Claim::Conflict, user);
                    dma |= r == Claim::Ok;
                }
                _ => {
                    clear_in(&w, s);
                    user = false;
                    dma = false;
                }
            }
            let tag = (w.load(Ordering::Relaxed) >> s) & 0b11;
            assert!(tag != USER | DMA);
            assert_eq!(tag & USER != 0, user);
            assert_eq!(tag & DMA != 0, dma);
        }
    }

    /// Claims on one frame never disturb another frame's tag in the word.
    #[kani::proof]
    #[kani::unwind(3)]
    fn prove_claims_frame_local() {
        let init: u64 = kani::any();
        let w = AtomicU64::new(init);
        let (a, b): (u64, u64) = (kani::any(), kani::any());
        kani::assume(a < PER_WORD && b < PER_WORD && a != b);
        if kani::any() {
            let _ = claim_in(&w, a * 2, USER, DMA);
        } else if kani::any() {
            let _ = claim_in(&w, a * 2, DMA, USER);
        } else {
            clear_in(&w, a * 2);
        }
        let now = w.load(Ordering::Relaxed);
        assert_eq!((now >> (b * 2)) & 0b11, (init >> (b * 2)) & 0b11);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn unpublished_user_claim_is_refused() {
        assert_eq!(super::claim_user(4096), super::Claim::Conflict);
    }

    use super::*;

    #[test]
    fn word_level_exclusion() {
        let w = AtomicU64::new(0);
        assert_eq!(claim_in(&w, 4, USER, DMA), Claim::Ok);
        assert_eq!(claim_in(&w, 4, USER, DMA), Claim::Ok);
        assert_eq!(claim_in(&w, 4, DMA, USER), Claim::Conflict);
        assert_eq!(claim_in(&w, 6, DMA, USER), Claim::Ok);
        assert_eq!(claim_in(&w, 6, USER, DMA), Claim::Conflict);
        clear_in(&w, 4);
        assert_eq!(claim_in(&w, 4, DMA, USER), Claim::Ok);
    }
}
