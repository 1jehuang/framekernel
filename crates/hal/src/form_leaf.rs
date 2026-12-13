//! FormLang leaf boundary for frame copy / frame zero (FORM-CODEV G3, G4).
//!
//! The FormLang `Sys` program `bulkCopy` (`FormLang/Sys/Examples.lean`) is
//! proved, for every `n` and disjoint buffers (`bulkCopy_spec`):
//!
//! ```text
//! r0 = dst, r1 = src, r2 = n
//! ∀ j, mem'[j] = if dst ≤ j < dst + n then mem[src + (j - dst)] else mem[j]
//! ```
//!
//! [`copy_words`] states exactly that postcondition over `u64` words as a
//! Verus spec. Rust callers verify against the spec, never against the
//! implementation. Two implementations meet it:
//!
//! * [`copy_words_rust`]: the Rust reference loop, verified by Verus against
//!   the same postcondition (crate root `crates/hal/verus/form_leaf.rs`).
//! * `rk_form_bulk_copy`: the FormLang-emitted SysV leaf, linked from a `.o`
//!   by `build.rs` when the `form-leaf` feature is on and the object exists
//!   (`cfg(form_leaf_linked)`). Its Verus spec is `external_body`: trusted
//!   from the Lean theorem and G1/G2 wrapper proof. G16 pins the declarations
//!   and ELF inputs, not the linker or shims. Disjointness (`hdis`) follows from `&mut`
//!   and `&` slices never overlap.
//!
//! ABI (SysV x86-64): `rdi = dst`, `rsi = src`, `rdx = n` words, matching
//! `r0, r1, r2`. FormLang memory is word addressed (`j + 1` is the next
//! word), so the emitted leaf must step 8 bytes per word (gap G10).
//!
//! The zero leaf (`rk_form_frame_zero`) has the same shape with `src`
//! replaced by the constant 0. FormLang's `frameZero_spec`/`frameZero8_spec`
//! (`Sys/ByteMem.lean`) fix the length at 512 words, so only `n == FRAME_WORDS`
//! goes to the leaf.
//!
//! Until the leaf is linked, both entry points run the verified Rust loops.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Words per 4 KiB frame.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FRAME_WORDS: usize = 512;

// Emitted symbols and ABI (FormLang `x64obj`, `scripts/x64/harness*.c`):
// FormLang memory is word addressed with base 0, so every pointer argument is
// a *word index* `addr / 8` and the leaf stores to `8 * index`. The pointer
// must be 8-aligned (all `u64` slices are). `form_frame_zero` takes no length:
// it is `frameZero8 = lower (zeroWords 512)`, exactly one 4 KiB frame.
// The objects are SysV; `extern "sysv64"` keeps that on x86_64-unknown-uefi,
// whose `extern "C"` is the Microsoft x64 ABI.
#[cfg(all(feature = "form-leaf", form_leaf_linked))]
include!("../form_frame_abi.rs");

/// Form leaves receive word indices. For a valid aligned slice every
/// addressed byte, including the last byte of the last word, is preserved.
#[cfg(any(verus_keep_ghost, test, all(feature = "form-leaf", form_leaf_linked)))]
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == addr / 8,
        addr % 8 == 0 ==> 8 * r == addr,
))]
fn word_index(addr: u64) -> u64 {
    addr / 8
}

#[cfg(verus_keep_ghost)]
verus! {
    pub proof fn indexed_byte(addr: u64, r: u64, i: nat, byte: nat)
        requires
            8 * r == addr,
            byte < 8,
            addr + 8 * i + 7 <= u64::MAX,
        ensures
            8 * (r + i) + byte == addr + 8 * i + byte,
            8 * (r + i) + byte <= u64::MAX,
    {}
}

/// Shim: pointer API to the word-index leaf.
#[cfg(all(feature = "form-leaf", form_leaf_linked))]
#[inline]
unsafe fn rk_form_bulk_copy(dst: *mut u64, src: *const u64, n: usize) {
    debug_assert!(dst.is_aligned() && src.is_aligned());
    // SAFETY: forwarded from the caller; aligned pointers make `addr / 8`
    // exact, so the leaf addresses exactly `[dst, dst + n)`, `[src, src + n)`.
    unsafe { form_bulk_copy(word_index(dst as u64), word_index(src as u64), n as u64) }
}

/// Shim: pointer API to the word-index frame-zero leaf (`FRAME_WORDS` words).
#[cfg(all(feature = "form-leaf", form_leaf_linked))]
#[inline]
unsafe fn rk_form_frame_zero(dst: *mut u64) {
    debug_assert!(dst.is_aligned());
    // SAFETY: forwarded from the caller (`FRAME_WORDS` writable words at `dst`).
    unsafe { form_frame_zero(word_index(dst as u64)) }
}

/// True when the FormLang leaves are linked into this build.
pub const LEAF_LINKED: bool = cfg!(all(feature = "form-leaf", form_leaf_linked));

/// Rust reference for `bulkCopy`: verified against the same postcondition as
/// [`copy_words`].
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires
        n <= old(dst)@.len(),
        n <= src@.len(),
    ensures
        final(dst)@.len() == old(dst)@.len(),
        forall|j: int| 0 <= j < final(dst)@.len() ==> #[trigger] final(dst)@[j]
            == if j < n { src@[j] } else { old(dst)@[j] },
))]
pub fn copy_words_rust(dst: &mut [u64], src: &[u64], n: usize) {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= n,
            n <= dst@.len(),
            n <= src@.len(),
            dst@.len() == old(dst)@.len(),
            forall|j: int| 0 <= j < dst@.len() ==> #[trigger] dst@[j]
                == if j < i { src@[j] } else { old(dst)@[j] },
        decreases n - i,
    ))]
    while i < n {
        dst[i] = src[i];
        i += 1;
    }
}

/// Rust reference for frame zero: verified against [`zero_words`]'s spec.
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires n <= old(dst)@.len(),
    ensures
        final(dst)@.len() == old(dst)@.len(),
        forall|j: int| 0 <= j < final(dst)@.len() ==> #[trigger] final(dst)@[j]
            == if j < n { 0u64 } else { old(dst)@[j] },
))]
pub fn zero_words_rust(dst: &mut [u64], n: usize) {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= n,
            n <= dst@.len(),
            dst@.len() == old(dst)@.len(),
            forall|j: int| 0 <= j < dst@.len() ==> #[trigger] dst@[j]
                == if j < i { 0u64 } else { old(dst)@[j] },
        decreases n - i,
    ))]
    while i < n {
        dst[i] = 0;
        i += 1;
    }
}

/// The FormLang `bulkCopy` leaf when linked, else [`copy_words_rust`].
/// Spec = `bulkCopy_spec` (see the module doc).
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires
        n <= old(dst)@.len(),
        n <= src@.len(),
    ensures
        final(dst)@.len() == old(dst)@.len(),
        forall|j: int| 0 <= j < final(dst)@.len() ==> #[trigger] final(dst)@[j]
            == if j < n { src@[j] } else { old(dst)@[j] },
))]
#[inline]
pub fn copy_words(dst: &mut [u64], src: &[u64], n: usize) {
    assert!(n <= dst.len() && n <= src.len());
    #[cfg(all(feature = "form-leaf", form_leaf_linked))]
    // SAFETY: `n` is within both slices (checked above); `&mut`/`&` borrows
    // are disjoint, which is `bulkCopy_spec`'s `hdis`; the leaf touches only
    // `[dst, dst + n)` and `[src, src + n)` words and follows the SysV ABI.
    unsafe {
        rk_form_bulk_copy(dst.as_mut_ptr(), src.as_ptr(), n);
    }
    #[cfg(not(all(feature = "form-leaf", form_leaf_linked)))]
    copy_words_rust(dst, src, n);
}

/// The FormLang frame-zero leaf when linked, else [`zero_words_rust`].
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires n <= old(dst)@.len(),
    ensures
        final(dst)@.len() == old(dst)@.len(),
        forall|j: int| 0 <= j < final(dst)@.len() ==> #[trigger] final(dst)@[j]
            == if j < n { 0u64 } else { old(dst)@[j] },
))]
#[inline]
pub fn zero_words(dst: &mut [u64], n: usize) {
    assert!(n <= dst.len());
    // The emitted leaf is fixed at one frame (`frameZero` = `zeroWords 512`);
    // other lengths use the verified Rust loop.
    #[cfg(all(feature = "form-leaf", form_leaf_linked))]
    if n == FRAME_WORDS {
        // SAFETY: `n == FRAME_WORDS <= dst.len()` (checked above); the leaf
        // stores only to `[dst, dst + FRAME_WORDS)` words, SysV ABI.
        unsafe { rk_form_frame_zero(dst.as_mut_ptr()) };
        return;
    }
    zero_words_rust(dst, n);
}

/// Example verified caller: a full-frame copy is an exact clone, derived
/// only from [`copy_words`]'s spec (the Lean theorem when the leaf is linked).
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires old(dst)@.len() == FRAME_WORDS, src@.len() == FRAME_WORDS,
    ensures final(dst)@ == src@,
))]
pub fn copy_frame_words(dst: &mut [u64], src: &[u64]) {
    copy_words(dst, src, FRAME_WORDS);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(dst@ =~= src@);
    }
}

/// Example verified caller: a zeroed frame holds only zero words.
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires old(dst)@.len() == FRAME_WORDS,
    ensures forall|j: int| 0 <= j < FRAME_WORDS ==> #[trigger] final(dst)@[j] == 0u64,
))]
pub fn zero_frame_words(dst: &mut [u64]) {
    zero_words(dst, FRAME_WORDS);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// xorshift64*, deterministic so failures replay.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
    }

    /// The postcondition both implementations must meet.
    fn copy_post(old: &[u64], src: &[u64], n: usize, new: &[u64]) -> bool {
        new.len() == old.len()
            && (0..new.len()).all(|j| new[j] == if j < n { src[j] } else { old[j] })
    }

    /// Differential test: leaf (via `copy_words`/`zero_words`) vs Rust
    /// reference on random lengths, contents and prefixes, including 0 and
    /// a full frame. Without the `.o` this checks the fallback path and the
    /// spec predicate only; `LEAF_LINKED` says which ran.
    #[test]
    fn differential_rust_vs_leaf() {
        eprintln!("form_leaf: LEAF_LINKED = {LEAF_LINKED}");
        #[cfg(all(feature = "form-leaf", target_arch = "x86_64"))]
        assert!(
            LEAF_LINKED,
            "form-leaf differential must run the emitted code"
        );
        let mut r = Rng(0x9E37_79B9_7F4A_7C15);
        for iter in 0..2000 {
            let len = match iter % 4 {
                0 => FRAME_WORDS,
                1 => 0,
                _ => (r.next() % (2 * FRAME_WORDS as u64)) as usize,
            };
            let n = if len == 0 {
                0
            } else {
                (r.next() % (len as u64 + 1)) as usize
            };
            let src: Vec<u64> = (0..len).map(|_| r.next()).collect();
            let old: Vec<u64> = (0..len).map(|_| r.next()).collect();

            let mut a = old.clone();
            let mut b = old.clone();
            copy_words(&mut a, &src, n);
            copy_words_rust(&mut b, &src, n);
            assert_eq!(a, b, "copy diverged: len={len} n={n} iter={iter}");
            assert!(copy_post(&old, &src, n, &a));

            let zeros = vec![0u64; len];
            let mut a = old.clone();
            let mut b = old.clone();
            zero_words(&mut a, n);
            zero_words_rust(&mut b, n);
            assert_eq!(a, b, "zero diverged: len={len} n={n} iter={iter}");
            assert!(copy_post(&old, &zeros, n, &a));

            // Full frame: the only length the zero leaf takes; `len` may
            // exceed it, so words past the frame must survive.
            if len >= FRAME_WORDS {
                let mut a = old.clone();
                let mut b = old.clone();
                zero_words(&mut a, FRAME_WORDS);
                zero_words_rust(&mut b, FRAME_WORDS);
                assert_eq!(a, b, "frame zero diverged: len={len} iter={iter}");
                assert!(copy_post(&old, &zeros, FRAME_WORDS, &a));
            }
        }
    }

    #[test]
    fn shim_word_addresses() {
        for base in [0, 4096, 1 << 48, u64::MAX - 4095] {
            for offset in 0..4096 {
                assert_eq!(
                    (word_index(base) + offset / 8) * 8 + offset % 8,
                    base + offset
                );
            }
        }
    }

    #[test]
    fn frame_callers() {
        let src: Vec<u64> = (0..FRAME_WORDS as u64).map(|i| i * 3 + 1).collect();
        let mut dst = vec![7u64; FRAME_WORDS];
        copy_frame_words(&mut dst, &src);
        assert_eq!(dst, src);
        zero_frame_words(&mut dst);
        assert!(dst.iter().all(|&w| w == 0));
    }

    #[test]
    #[should_panic]
    fn copy_rejects_out_of_bounds() {
        let mut d = [0u64; 4];
        copy_words(&mut d, &[1, 2], 3);
    }
}
