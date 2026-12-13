//! The per-leaf decision of `mprotect` (`paging::walk::protect_page_in`):
//! which entry replaces a live 4 KiB leaf `e` when its protection becomes
//! `flags`.
//!
//! Verus (root `crates/hal/verus/protect_plan.rs`, with the production
//! `pt_core` included by path), for every entry and flag word:
//! - a shared CAS leaf (`FLAG_SHARED` without `FLAG_SHM`) is never left
//!   writable: a W request clears the leaf and reports `broken` (the caller
//!   CoW-breaks it after the TLB ack), otherwise W stays clear;
//! - a fork-CoW leaf never gets hardware W (the permission goes to
//!   `FLAG_COW_W` exactly on W requests) and retains its generation;
//! - a rewritten leaf keeps the frame, is live, and is exactly what
//!   `checked_leaf_4k` admits plus admitted soft bits.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use super::pt_core::{
    ADDR, COW_GEN_MASK, COW_SOFT, FLAG_COW, FLAG_COW_W, FLAG_SHARED, FLAG_SHM, FLAG_WRITABLE,
    PageFlags, checked_leaf_4k, soft_bits_admitted,
};
#[cfg(verus_keep_ghost)]
use super::pt_core::{lemma_consts, live};

/// New leaf (0 = clear the slot) and whether a shared leaf was broken.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.1 == (e & (FLAG_SHARED | FLAG_SHM) == FLAG_SHARED && flags.0 & FLAG_WRITABLE != 0),
        r.1 ==> r.0 == 0,
        r.0 != 0 && e & FLAG_COW != 0 ==> r.0 & COW_GEN_MASK == e & COW_GEN_MASK
            && (r.0 & FLAG_COW_W != 0) == (flags.0 & FLAG_WRITABLE != 0),
        r.0 != 0 ==> r.0 & ADDR == e & ADDR && live(r.0),
        r.0 != 0 && e & (FLAG_SHARED | FLAG_SHM) == FLAG_SHARED ==> r.0 & FLAG_WRITABLE == 0,
        r.0 != 0 && e & FLAG_COW != 0 ==> r.0 & FLAG_WRITABLE == 0 && r.0 & FLAG_COW != 0,
))]
pub(crate) fn protect_leaf(va: u64, e: u64, flags: PageFlags) -> (u64, bool) {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_consts(); }
    let (fl, soft, broken) =
        if e & (FLAG_SHARED | FLAG_SHM) == FLAG_SHARED && flags.0 & FLAG_WRITABLE != 0 {
            (flags, 0, true)
        } else if e & FLAG_COW != 0 {
            // Fork CoW: the frame may still be shared, so W stays clear and
            // the new permission is recorded in `FLAG_COW_W`.
            let w = if flags.0 & FLAG_WRITABLE != 0 {
                FLAG_COW_W
            } else {
                0
            };
            (
                PageFlags(flags.0 & !FLAG_WRITABLE),
                (e & (FLAG_COW | COW_GEN_MASK)) | w,
                false,
            )
        } else if e & FLAG_SHARED != 0 {
            (flags, e & (FLAG_SHARED | FLAG_SHM), false)
        } else {
            (flags, 0, false)
        };
    // Same admission as `map_4k_soft_in`; a refused leaf ends unmapped.
    if broken || !soft_bits_admitted(soft, fl.0) || fl.0 & (FLAG_SHARED | COW_SOFT) != 0 {
        return (0, broken);
    }
    match checked_leaf_4k(va, e & ADDR, fl) {
        Ok(l) => {
            #[cfg(verus_keep_ghost)]
            proof! {
                let f = fl.0;
                assert(l & ADDR == e & ADDR && soft & !((1u64 << 9) | (1u64 << 11) | (1u64 << 52) | (0x3fu64 << 53)) == 0
                    ==> (l | soft) & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64) by (bit_vector);
                assert(l & (1u64 | (1u64 << 10)) != 0 ==> (l | soft) & (1u64 | (1u64 << 10)) != 0) by (bit_vector);
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                let f = fl.0;
                let fr = e & ADDR;
                // Neither the physical address nor admitted flags can supply
                // generation bits or resurrect revoked logical write access.
                assert(f & (FLAG_SHARED | COW_SOFT) == 0 && fr == e & ADDR
                    && (l == fr | f || l == fr | f | 1u64)
                    ==> (l | soft) & COW_GEN_MASK == soft & COW_GEN_MASK
                        && (l | soft) & FLAG_COW_W == soft & FLAG_COW_W) by (bit_vector);
                assert((soft == (e & (FLAG_COW | COW_GEN_MASK)) | 0
                    || soft == (e & (FLAG_COW | COW_GEN_MASK)) | FLAG_COW_W)
                    ==> soft & COW_GEN_MASK == e & COW_GEN_MASK) by (bit_vector);
                assert(((e & (FLAG_COW | COW_GEN_MASK)) | 0) & FLAG_COW_W == 0
                    && ((e & (FLAG_COW | COW_GEN_MASK)) | FLAG_COW_W) & FLAG_COW_W != 0) by (bit_vector);
                assert(FLAG_WRITABLE == 2u64) by (bit_vector);
                let g = flags.0;
                assert((g & !2u64) & 2u64 == 0) by (bit_vector);
                assert((e & (1u64 << 11)) | 0 == e & (1u64 << 11)) by (bit_vector);
                assert(soft & !((1u64 << 9) | (1u64 << 11) | (1u64 << 52) | (0x3fu64 << 53)) == 0 ==> soft & 2u64 == 0) by (bit_vector);
                assert(FLAG_COW == 2048u64) by (bit_vector);
                assert(soft & 2048u64 != 0 ==> (l | soft) & 2048u64 != 0) by (bit_vector);
                assert(e & 2048u64 != 0 ==> ((e & (2048u64 | (0x3fu64 << 53))) | 0) & 2048u64 != 0
                    && ((e & (2048u64 | (0x3fu64 << 53))) | (1u64 << 52)) & 2048u64 != 0) by (bit_vector);
                assert(fr == e & 0x000f_ffff_ffff_f000u64 && (l == fr | f || l == fr | f | 1u64) && f & 2u64 == 0 && soft & 2u64 == 0
                    ==> (l | soft) & 2u64 == 0) by (bit_vector);
            }
            (l | soft, false)
        }
        Err(_) => (0, false),
    }
}

#[cfg(test)]
mod tests {
    use super::super::pt_core::{FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_PROT_NONE, FLAG_USER};
    use super::*;

    /// The decision as `protect_page_in` computed it before the lift.
    fn reference(va: u64, e: u64, flags: PageFlags) -> (u64, bool) {
        let (fl, soft, broken) =
            if e & (FLAG_SHM | FLAG_SHARED) == FLAG_SHARED && flags.0 & FLAG_WRITABLE != 0 {
                (flags, 0u64, true)
            } else if e & FLAG_COW == FLAG_COW {
                let w = if flags.0 & FLAG_WRITABLE != 0 {
                    FLAG_COW_W
                } else {
                    0
                };
                (
                    PageFlags(flags.0 & !FLAG_WRITABLE),
                    (e & (COW_GEN_MASK | FLAG_COW)) | w,
                    false,
                )
            } else if e & FLAG_SHARED != 0 {
                (flags, e & (FLAG_SHARED | FLAG_SHM), false)
            } else {
                (flags, 0, false)
            };
        let leaf =
            if broken || !soft_bits_admitted(soft, fl.0) || fl.0 & (FLAG_SHARED | COW_SOFT) != 0 {
                None
            } else {
                checked_leaf_4k(va, e & ADDR, fl).ok().map(|l| l | soft)
            };
        (leaf.unwrap_or(0), broken)
    }

    #[test]
    fn protect_leaf_matches_pre_lift_decision() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let bits = [
            FLAG_PRESENT,
            FLAG_WRITABLE,
            FLAG_USER,
            FLAG_NO_EXECUTE,
            FLAG_PROT_NONE,
            FLAG_SHARED,
            FLAG_COW,
            FLAG_COW_W,
            1 << 53,
        ];
        for _ in 0..200_000 {
            let r = next();
            let pick = |r: u64| {
                bits.iter()
                    .enumerate()
                    .fold(0, |a, (i, b)| if r >> i & 1 != 0 { a | b } else { a })
            };
            let e = (next() & ADDR & 0xffff_f000) | pick(r);
            let flags = PageFlags(
                pick(r >> 16) & !(FLAG_COW | FLAG_COW_W | (1 << 53))
                    | if r >> 40 & 15 == 0 { FLAG_SHARED } else { 0 },
            );
            let va = match r >> 44 & 3 {
                0 => 0x40_0000 + (next() & 0xfff_f000),
                1 => 0xffff_8000_0000_0000,
                2 => next(),
                _ => 0x7fff_ffff_f000,
            };
            assert_eq!(
                protect_leaf(va, e, flags),
                reference(va, e, flags),
                "e={e:#x} f={:#x} va={va:#x}",
                flags.0
            );
        }
    }
}
