//! Spectre v1 (bounds-check bypass) hardening for side-door entry paths.
//!
//! TenancySpec (form-lang) assumes every bounds- or authority-checked
//! side-door syscall path cannot speculatively run past a failed check.
//! Two tools, as in Linux (`array_index_nospec`, `barrier_nospec`):
//! * [`index_nospec`]: branchless clamp of a user index after its bounds
//!   check (Kani `index_nospec_in_bounds`).
//! * [`barrier`]: `lfence` after a check whose result gates side effects
//!   (no index to mask, e.g. capability checks). Returns a [`Fenced`] token
//!   that only this function constructs, so a caller that must return
//!   `Fenced` provably executed the fence on its success path.

use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Proof that [`barrier`] ran. Private field: not constructible elsewhere.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fenced(());

static BARRIERS: AtomicU64 = AtomicU64::new(0);
#[cfg(kani)]
static GHOST_FENCES: AtomicU64 = AtomicU64::new(0);

/// Serialize speculation: no later instruction executes, even
/// speculatively, until earlier ones (the check's loads/compares) retire.
#[inline(always)]
pub fn barrier() -> Fenced {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    // SAFETY: `lfence` only orders execution; it reads/writes no memory,
    // touches no registers or flags and is valid in every privilege level.
    unsafe {
        core::arch::asm!("lfence", options(nostack, preserves_flags));
    }
    #[cfg(kani)]
    GHOST_FENCES.fetch_add(1, Relaxed);
    BARRIERS.fetch_add(1, Relaxed);
    Fenced(())
}

/// Barriers executed since boot (tests assert the fence is on a path).
pub fn barrier_count() -> u64 {
    BARRIERS.load(Relaxed)
}

/// Linux `array_index_mask_nospec`: `!0` if `index < size`, else 0,
/// computed without a branch the CPU could mispredict.
#[inline(always)]
pub fn index_mask_nospec(index: usize, size: usize) -> usize {
    (!(index | size.wrapping_sub(1).wrapping_sub(index)) as isize >> (usize::BITS - 1)) as usize
}

/// Linux `array_index_nospec`: `index` if `index < size`, else 0, without
/// a branch. Use after the architectural bounds check.
#[inline(always)]
pub fn index_nospec(index: usize, size: usize) -> usize {
    index & index_mask_nospec(index, size)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// Cost contract: one fence (ghost-counted in place of `lfence`) and one
    /// counter bump per call, nothing else.
    #[kani::proof]
    fn cost_barrier_one_fence() {
        let (f0, b0) = (GHOST_FENCES.load(Relaxed), BARRIERS.load(Relaxed));
        let _ = barrier();
        assert_eq!(GHOST_FENCES.load(Relaxed) - f0, 1);
        assert_eq!(BARRIERS.load(Relaxed) - b0, 1);
    }

    /// Masked index is always in bounds and is the identity in bounds.
    /// (Linux's mask, like ours, needs `size <= isize::MAX`.)
    #[kani::proof]
    fn index_nospec_in_bounds() {
        let i: usize = kani::any();
        let n: usize = kani::any();
        kani::assume(n > 0 && n <= isize::MAX as usize);
        let r = index_nospec(i, n);
        assert!(r < n);
        assert!(i >= n || r == i);
        assert!(i < n || r == 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_matches_bounds() {
        for n in [1usize, 2, 7, 4096, isize::MAX as usize] {
            for i in [0usize, 1, n - 1, n, n + 1, usize::MAX] {
                assert_eq!(index_nospec(i, n), if i < n { i } else { 0 }, "i={i} n={n}");
            }
        }
        let c = barrier_count();
        let _ = barrier();
        assert!(barrier_count() > c);
    }
}
