//! One level of the usercopy permission walk (`uaccess::user_page_access`).
//!
//! Verus (root `crates/hal/verus/uaccess_walk.rs`), for every entry, level,
//! access kind and shared-path state:
//! - nothing but a present, user-accessible entry is ever passed (Allow,
//!   CowShared or Descend all imply P and U);
//! - a write is `Allow`ed only through a hardware-writable leaf that was
//!   not reached via a lazily shared (fork) table link;
//! - a write is `CowShared` (allowed, but the fault handler must break a
//!   share first) only on a real fork-CoW leaf (`COW | COW_W`) or below a
//!   shared link, and a read is never CowShared;
//! - descent only follows a present, user, non-huge, non-null link, writable
//!   for a write unless it is a shared link, which is then remembered;
//! - each descent names an aligned, complete 4 KiB page within 52 address bits;
//! - a PS bit at PML4 level and every level-1 outcome terminate the walk.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Present.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const P: u64 = 1 << 0;
/// Writable.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const W: u64 = 1 << 1;
/// User.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const U: u64 = 1 << 2;
/// Page size (huge leaf) at levels 3/2.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HUGE: u64 = 1 << 7;
/// Fork CoW share marker on a level-1 leaf.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const COW: u64 = 1 << 11;
/// Logical write permission of a CoW leaf.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const COW_W: u64 = 1 << 52;
/// Next-table address bits.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TABLE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

/// Outcome of one level.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Deny,
    Allow,
    CowShared,
    Descend { table: u64, via_shared: bool },
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn pu(e: u64) -> bool {
    e & 1u64 != 0 && e & 4u64 != 0
}

pub open spec fn shared_link(e: u64) -> bool {
    e & (1u64 | 2u64 | 0x80u64 | 0x800u64) == (1u64 | 0x800u64)
}

/// Is `shift` one of the four walk levels?
pub open spec fn level(shift: u64) -> bool {
    shift == 39 || shift == 30 || shift == 21 || shift == 12
}

} // verus!

/// One walk level at `shift` (39, 30, 21, 12) for `entry`. `via_shared`: a
/// shared link was crossed above (only tracked for writes, so it implies
/// `write`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires level(shift), via_shared ==> write,
    ensures
        r != Step::Deny ==> pu(entry),
        !write ==> r == if !pu(entry) {
            Step::Deny
        } else if shift == 12 {
            Step::Allow
        } else if entry & 0x80u64 != 0 {
            if shift == 39 { Step::Deny } else { Step::Allow }
        } else if entry & 0x000f_ffff_ffff_f000u64 == 0 {
            Step::Deny
        } else {
            Step::Descend { table: entry & 0x000f_ffff_ffff_f000u64, via_shared: false }
        },
        write ==> r == if !pu(entry) {
            Step::Deny
        } else if shift == 12 {
            if entry & 2u64 != 0 {
                if via_shared { Step::CowShared } else { Step::Allow }
            } else if entry & 0x0010_0000_0000_0800u64 == 0x0010_0000_0000_0800u64 {
                Step::CowShared
            } else { Step::Deny }
        } else if entry & 0x80u64 != 0 {
            if shift == 39 || entry & 2u64 == 0 { Step::Deny }
            else if via_shared { Step::CowShared } else { Step::Allow }
        } else if entry & 0x000f_ffff_ffff_f000u64 == 0 || (entry & 2u64 == 0 && !shared_link(entry)) {
            Step::Deny
        } else {
            Step::Descend { table: entry & 0x000f_ffff_ffff_f000u64, via_shared: via_shared || shared_link(entry) }
        },
        r == Step::Allow ==> (!write || (entry & 2u64 != 0 && !via_shared)),
        r == Step::Allow || r == Step::CowShared ==> (shift == 12 || ((shift == 30 || shift == 21) && entry & 0x80u64 != 0)),
        r == Step::CowShared ==> write && (via_shared || (shift == 12 && entry & 0x0010_0000_0000_0800u64 == 0x0010_0000_0000_0800u64)),
        shift == 39 && entry & 0x80u64 != 0 ==> r == Step::Deny,
        match r {
            Step::Descend { table, via_shared: v } => shift != 12 && entry & 0x80u64 == 0
                && table == entry & 0x000f_ffff_ffff_f000u64 && table != 0
                && table & 0xfffu64 == 0 && table + 4095 < 0x0010_0000_0000_0000int
                && (write ==> (entry & 2u64 != 0 || shared_link(entry)))
                && v == (via_shared || (write && shared_link(entry))),
            _ => true,
        },
))]
pub fn walk_step(shift: u64, entry: u64, write: bool, via_shared: bool) -> Step {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(P == 1u64 && W == 2u64 && U == 4u64 && HUGE == 0x80u64 && COW == 0x800u64
            && COW_W == 0x0010_0000_0000_0000u64) by (bit_vector);
        assert(P | U == 5u64 && P | U | W == 7u64 && COW | COW_W == 0x0010_0000_0000_0800u64) by (bit_vector);
        assert((entry & 7u64 == 7u64) ==> (entry & 1u64 != 0 && entry & 4u64 != 0 && entry & 2u64 != 0)) by (bit_vector);
        assert((pu(entry) && entry & 2u64 != 0) ==> entry & 7u64 == 7u64) by (bit_vector);
        assert(pu(entry) ==> entry & 5u64 == 5u64) by (bit_vector);
        assert((entry & 5u64 == 5u64) ==> (entry & 1u64 != 0 && entry & 4u64 != 0)) by (bit_vector);
        assert((entry & 7u64 & !2u64) == (entry & 5u64)) by (bit_vector);
        assert((5u64 & !2u64) == 5u64 && (7u64 & !2u64) == 5u64) by (bit_vector);
        assert((1u64 | 4u64 | 2u64) == 7u64 && (1u64 | 4u64 | 0u64) == 5u64) by (bit_vector);
        assert(shared_link(entry) ==> entry & 0x80u64 == 0 && entry & 1u64 != 0) by (bit_vector);
    }
    let shared = shift != 12 && write && crate::pt_share::is_shared_link(entry);
    let via = via_shared || shared;
    let required = P | U | if write && !shared { W } else { 0 };
    let cow_ok = shift == 12 && write && entry & (COW | COW_W) == COW | COW_W;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(required == 5u64 || required == 7u64);
        assert(required & !W == 5u64);
    }
    if entry & required != required && !(cow_ok && entry & (required & !W) == required & !W) {
        return Step::Deny;
    }
    if shift == 12 {
        // At level 1 bit 7 is PAT, not a huge-page marker.
        return if entry & required == required && !via {
            Step::Allow
        } else {
            Step::CowShared
        };
    }
    if entry & HUGE != 0 {
        // PS is reserved at PML4; a huge leaf below a shared link is shared.
        return if shift == 39 {
            Step::Deny
        } else if !via {
            Step::Allow
        } else {
            Step::CowShared
        };
    }
    let table = entry & TABLE_ADDRESS_MASK;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(table & 0xfffu64 == 0 && table <= 0x000f_ffff_ffff_f000u64) by (bit_vector)
            requires table == entry & 0x000f_ffff_ffff_f000u64;
    }
    if table == 0 {
        return Step::Deny;
    }
    Step::Descend {
        table,
        via_shared: via,
    }
}
