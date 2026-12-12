//! Pure entry steps of lazily shared user page-table subtrees (O(1) fork).
//!
//! Fork does not copy the user half: it rewrites the (at most two) user
//! PML4 links of the parent to [`shared_link`] form and copies those two
//! entries into the child, taking one table reference each. A shared link
//! has the hardware Writable bit clear, and x86 ANDs R/W over every level of
//! a walk, so no translation through it is writable, whatever the lower
//! entries say ([`lemma_walk_through_shared_is_read_only`]). Both address
//! spaces read the same tables until one of them needs to change something
//! under the link. Then it either adopts the table (sole holder:
//! [`adopt_link`]) or copies it, rewriting each child link of the shared
//! table with [`push_down`] in BOTH copies (so the children become shared,
//! one more reference each) and installing the copy with [`private_link`].
//! Leaves (level 1) keep the existing per-frame CoW (`cowref`).
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (crate root `crates/hal/verus/pt_share.rs`, `scripts/verify-verus.sh`).
//! Proved for every 64-bit entry:
//! - [`shared_link`] clears W, sets the marker, keeps the frame address and
//!   P/U/NX, and is recognised by [`is_shared_link`] (W clear required).
//! - [`adopt_link`] / [`private_link`] restore W, clear the marker, keep
//!   P/U/NX, and name the right table.
//! - [`push_down`] keeps non-present entries, refuses huge leaves, and maps
//!   every present table link to its shared form with the same table,
//!   asking for exactly one new reference.
//! - Any 4-level walk with a shared link on it is read-only.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const P: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const W: u64 = 1 << 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const U: u64 = 1 << 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HUGE: u64 = 1 << 7;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const NX: u64 = 1 << 63;
/// Physical-address field of an entry.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ADDR: u64 = 0x000f_ffff_ffff_f000;
/// Software bit 11 on a NON-leaf entry: the table it links may be linked by
/// other address spaces too (one `cowref` reference per extra link). Bit 11
/// is `FLAG_COW` on a leaf; the two never meet (different levels).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TBL_SHARED: u64 = 1 << 11;

#[cfg(verus_keep_ghost)]
verus! {
/// Spec of [`is_shared_link`].
pub open spec fn shared_spec(e: u64) -> bool {
    e & (P | W | HUGE | TBL_SHARED) == (P | TBL_SHARED)
}

pub proof fn lemma_k()
    ensures
        P == 1u64, W == 2u64, U == 4u64, HUGE == 0x80u64, NX == 1u64 << 63,
        ADDR == 0x000f_ffff_ffff_f000u64, TBL_SHARED == 0x800u64,
        P | W | HUGE | TBL_SHARED == (1u64 | 2u64 | 0x80u64 | 0x800u64),
        P | TBL_SHARED == (1u64 | 0x800u64), P | HUGE == (1u64 | 0x80u64),
        P | W | HUGE == (1u64 | 2u64 | 0x80u64), P | W == (1u64 | 2u64),
        TBL_SHARED | ADDR == (0x800u64 | 0x000f_ffff_ffff_f000u64),
{
    assert(1u64 << 0 == 1u64 && 1u64 << 1 == 2u64 && 1u64 << 2 == 4u64 && 1u64 << 7 == 0x80u64
        && 1u64 << 11 == 0x800u64) by (bit_vector);
}
}

/// A present, writable, non-huge link a fork may share in place.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (e & (P | W | HUGE) == (P | W)),
))]
pub const fn shareable(e: u64) -> bool {
    e & (P | W | HUGE) == P | W
}

/// A present, read-only, non-huge link carrying the shared marker. A marked
/// entry with W set is NOT shared (never produced; rejected as corrupt).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == shared_spec(e),
))]
pub const fn is_shared_link(e: u64) -> bool {
    let r = (e & W == 0) && e & (P | HUGE | TBL_SHARED) == P | TBL_SHARED;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert(((e & 2u64 == 0) && e & (1u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64))
            == (e & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64))) by (bit_vector);
    }
    r
}

/// The shared (read-only, marked) form of a table link.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r & W == 0,
        r & TBL_SHARED != 0,
        r & ADDR == e & ADDR,
        r & P == e & P, r & U == e & U, r & NX == e & NX, r & HUGE == e & HUGE,
        e & (P | HUGE) == P ==> shared_spec(r),
        r == (e & !W) | TBL_SHARED,
))]
pub const fn shared_link(e: u64) -> u64 {
    let r = (e & !W) | TBL_SHARED;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert(r == (e & !2u64) | 0x800u64 ==> (r & 2u64 == 0 && r & 0x800u64 != 0
            && r & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64
            && r & 1u64 == e & 1u64 && r & 4u64 == e & 4u64
            && r & (1u64 << 63) == e & (1u64 << 63) && r & 0x80u64 == e & 0x80u64
            && (e & (1u64 | 0x80u64) == 1u64 ==> r & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64))))
            by (bit_vector);
    }
    r
}

/// Re-own a shared link whose table this address space now holds alone.
/// Only W and the sharing marker may change, preserving cache and accessed bits.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (e & !TBL_SHARED) | W,
        r & W != 0, r & TBL_SHARED == 0, r & ADDR == e & ADDR,
        r & P == e & P, r & U == e & U, r & NX == e & NX, r & HUGE == e & HUGE,
        !shared_spec(r),
))]
pub const fn adopt_link(e: u64) -> u64 {
    let r = (e & !TBL_SHARED) | W;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert(r == (e & !0x800u64) | 2u64 ==> (r & 2u64 != 0 && r & 0x800u64 == 0
            && r & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64
            && r & 1u64 == e & 1u64 && r & 4u64 == e & 4u64
            && r & (1u64 << 63) == e & (1u64 << 63) && r & 0x80u64 == e & 0x80u64
            && r & (1u64 | 2u64 | 0x80u64 | 0x800u64) != (1u64 | 0x800u64))) by (bit_vector);
    }
    r
}

/// The link to `table`, a private copy of the table `e` linked.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires table & ADDR == table,
    ensures
        r & W != 0, r & TBL_SHARED == 0, r & ADDR == table,
        r & P == e & P, r & U == e & U, r & NX == e & NX, r & HUGE == e & HUGE,
        !shared_spec(r),
))]
pub const fn private_link(e: u64, table: u64) -> u64 {
    let r = (e & !(TBL_SHARED | ADDR)) | table | W;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert(table & 0x000f_ffff_ffff_f000u64 == table
            && r == (e & !(0x800u64 | 0x000f_ffff_ffff_f000u64)) | table | 2u64 ==> (
            r & 2u64 != 0 && r & 0x800u64 == 0
            && r & 0x000f_ffff_ffff_f000u64 == table
            && r & 1u64 == e & 1u64 && r & 4u64 == e & 4u64
            && r & (1u64 << 63) == e & (1u64 << 63) && r & 0x80u64 == e & 0x80u64
            && r & (1u64 | 2u64 | 0x80u64 | 0x800u64) != (1u64 | 0x800u64))) by (bit_vector);
    }
    r
}

/// What one child link of a table being copied becomes (in the original and
/// in the copy alike).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum PushDown {
    /// Not present: copy unchanged, no reference.
    Keep,
    /// Write this shared link in both tables and take one more reference on
    /// the linked table.
    Share(u64),
    /// A huge leaf above level 1 (never created for user space): refuse.
    Huge,
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            PushDown::Keep => e & P == 0,
            PushDown::Huge => e & (P | HUGE) == (P | HUGE),
            PushDown::Share(n) => e & (P | HUGE) == P && n == (e & !W) | TBL_SHARED
                && n & W == 0 && shared_spec(n) && n & ADDR == e & ADDR
                && n & U == e & U && n & NX == e & NX,
        },
))]
pub fn push_down(e: u64) -> PushDown {
    if e & P == 0 {
        PushDown::Keep
    } else if e & HUGE != 0 {
        #[cfg(verus_keep_ghost)]
        proof! { lemma_k(); assert(e & 1u64 != 0 && e & 0x80u64 != 0 ==> e & (1u64 | 0x80u64) == (1u64 | 0x80u64)) by (bit_vector); }
        PushDown::Huge
    } else {
        #[cfg(verus_keep_ghost)]
        proof! { lemma_k(); assert(e & 1u64 != 0 && e & 0x80u64 == 0 ==> e & (1u64 | 0x80u64) == 1u64) by (bit_vector); }
        PushDown::Share(shared_link(e))
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// x86 effective write permission of a 4-level walk: R/W is ANDed over the
/// entries. A shared link anywhere on the walk makes it read-only.
pub proof fn lemma_walk_through_shared_is_read_only(e0: u64, e1: u64, e2: u64, e3: u64)
    requires
        shared_spec(e0) || shared_spec(e1) || shared_spec(e2) || shared_spec(e3),
    ensures e0 & e1 & e2 & e3 & W == 0,
{
    lemma_k();
    assert(e0 & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64)
        || e1 & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64)
        || e2 & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64)
        || e3 & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64)
        ==> e0 & e1 & e2 & e3 & 2u64 == 0) by (bit_vector);
}

} // verus!
