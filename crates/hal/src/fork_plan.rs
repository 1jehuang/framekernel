//! Pure decisions of fork copy-on-write (`paging::clone_user_pml4`,
//! `share_tree`/`clone_tree`/`populate_slot`, `cow_fault`) and of address
//! space teardown (`destroy`, `destroy_user_pml4`).
//!
//! This exact file is compiled by rustc into `hal` (`paging::fork_plan`) and
//! verified by Verus (crate root `crates/hal/verus/fork_plan.rs`,
//! `scripts/verify-verus.sh`). Production calls these functions; nothing
//! here is a copy.
//!
//! Proved for every 64-bit entry (the CoW rule `freeze_gate::ImgSt` assumes):
//! - Root slots ([`root_slot`]): the kernel half and a supervisor-only slot 0
//!   are copied into the child bit for bit (never user-accessible); only
//!   the two user slots are linked (shared, one `cowref` reference each);
//!   any other user slot or a huge user slot refuses the fork.
//! - Leaf fork ([`cow_candidate`] + [`cow_mark_entry`]): a present private
//!   user leaf becomes hardware read-only, `FLAG_COW`, same frame, logical
//!   write permission kept in `FLAG_COW_W`, generation changed; a writable
//!   user leaf therefore never stays writable in either address space.
//! - Write fault ([`cow_break_step`]): a marked leaf is written in place
//!   (same frame, W set) only when no other mapping holds the frame, else
//!   copied; a leaf without logical W is never made writable
//!   ([`lemma_fork_then_write`] composes the three).
//! - Teardown ([`destroy_entry`]): kernel-half slots are never visited, every
//!   live user entry is released exactly once, through the release kind its
//!   entry names (shared leaf reference, shared link reference, private
//!   subtree/frame), and an absent/huge entry is never released.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// A successful round need not have cleared a concurrent failure. Require
/// both its acknowledgement and a clean observation before copying.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == (acknowledged && !still_stale),
))]
pub(crate) fn recovered_for_copy(acknowledged: bool, still_stale: bool) -> bool {
    acknowledged && !still_stale
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const P: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const W: u64 = 1 << 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const U: u64 = 1 << 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const HUGE: u64 = 1 << 7;
/// Global bit (never set on user leaves fork may alias).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const G: u64 = 1 << 8;
/// `pt_core::FLAG_SHARED`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SHARED: u64 = 1 << 9;
/// `pt_core::FLAG_PROT_NONE`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PROT_NONE: u64 = 1 << 10;
/// `pt_core::FLAG_COW`; on a table link the same bit is `pt_share::TBL_SHARED`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const COW: u64 = 1 << 11;
/// `pt_core::FLAG_COW_W` (bit 52, `FLAG_SHM` on a `FLAG_SHARED` leaf).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const COW_W: u64 = 1 << 52;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SHM: u64 = 1 << 52;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const GEN_MASK: u64 = 0x3f << 53;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const GEN_ONE: u64 = 1 << 53;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const COW_SOFT: u64 = COW | COW_W | GEN_MASK;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const NX: u64 = 1 << 63;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ADDR: u64 = 0x000F_FFFF_FFFF_F000;
/// First PML4 slot of the kernel half.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const KERNEL_HALF: usize = 256;
/// User PML4 slots a fork links (0 and 1).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const USER_SLOTS: usize = 2;

#[cfg(verus_keep_ghost)]
verus! {

pub proof fn lemma_k()
    ensures
        P == 1u64, W == 2u64, U == 4u64, HUGE == 0x80u64, G == 0x100u64, SHARED == 0x200u64,
        PROT_NONE == 0x400u64, COW == 0x800u64, COW_W == 0x10_0000_0000_0000u64,
        SHM == 0x10_0000_0000_0000u64, GEN_MASK == 0x07e0_0000_0000_0000u64,
        GEN_ONE == 0x20_0000_0000_0000u64, NX == 0x8000_0000_0000_0000u64,
        COW_SOFT == 0x07f0_0000_0000_0800u64, ADDR == 0x000f_ffff_ffff_f000u64,
{
    assert(1u64 << 0 == 1u64 && 1u64 << 1 == 2u64 && 1u64 << 2 == 4u64 && 1u64 << 7 == 0x80u64
        && 1u64 << 8 == 0x100u64 && 1u64 << 9 == 0x200u64 && 1u64 << 10 == 0x400u64
        && 1u64 << 11 == 0x800u64 && 1u64 << 52 == 0x10_0000_0000_0000u64
        && 0x3fu64 << 53 == 0x07e0_0000_0000_0000u64 && 1u64 << 53 == 0x20_0000_0000_0000u64
        && 1u64 << 63 == 0x8000_0000_0000_0000u64) by (bit_vector);
    assert(0x800u64 | 0x10_0000_0000_0000u64 | 0x07e0_0000_0000_0000u64
        == 0x07f0_0000_0000_0800u64) by (bit_vector);
}

/// Hardware-writable user leaf (what a CPU may store through).
pub open spec fn hw_writable(e: u64) -> bool {
    e & (P | W | U) == (P | W | U)
}

/// A marked CoW leaf with logical write permission.
pub open spec fn cow_writable(e: u64) -> bool {
    e & (P | U | COW | COW_W) == (P | U | COW | COW_W)
}

pub open spec fn mark_spec(e: u64) -> u64 {
    (e & !(W | COW_SOFT)) | COW | (if e & (W | COW_W) != 0 { COW_W } else { 0 })
        | (((e & GEN_MASK) + GEN_ONE) as u64 & GEN_MASK)
}

pub open spec fn break_spec(e: u64, frame: u64) -> u64 {
    (e & !(ADDR | COW_SOFT)) | (frame & ADDR) | W
}

} // verus!

/// A leaf fork aliases (one more `shared_refs` reference) instead of copying
/// or CoW-marking: a read-only CAS frame, or a `FLAG_SHM` page (W allowed).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (e & SHARED != 0 && (e & W == 0 || e & SHM != 0)),
))]
pub const fn is_alias_leaf(e: u64) -> bool {
    e & SHARED != 0 && (e & W == 0 || e & SHM != 0)
}

/// A level-1 entry live fork may CoW-mark: a present private user leaf
/// (never `FLAG_SHARED`, so never a CAS or `FLAG_SHM` page), not global, not
/// huge, not W+X.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (e & (P | U | SHARED | HUGE | G) == (P | U) && !(e & W != 0 && e & NX == 0)),
        r ==> e & SHARED == 0 && !(e & SHARED != 0 && (e & W == 0 || e & SHM != 0)),
))]
pub const fn cow_candidate(e: u64) -> bool {
    let r = e & (P | U | SHARED | HUGE | G) == P | U && !(e & W != 0 && e & NX == 0);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert(e & (1u64 | 4u64 | 0x200u64 | 0x80u64 | 0x100u64) == (1u64 | 4u64)
            ==> e & 0x200u64 == 0) by (bit_vector);
    }
    r
}

/// Write-protect a private leaf for fork CoW: clear W, set `FLAG_COW`, keep
/// the logical write permission in `FLAG_COW_W`, bump the generation.
/// Preserve x86 accessed/dirty (bits 5/6) exactly. This covers the observed
/// word, not a later load: hardware must CAS against this same input.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == mark_spec(e),
        r & 0x60u64 == e & 0x60u64,
        r & W == 0,
        r & COW != 0,
        r & ADDR == e & ADDR,
        (r & COW_W != 0) == (e & (W | COW_W) != 0),
        r & (P | U | NX | SHARED | HUGE | G | PROT_NONE) == e & (P | U | NX | SHARED | HUGE | G | PROT_NONE),
        r & GEN_MASK != e & GEN_MASK,
        !hw_writable(r),
))]
pub const fn cow_mark_entry(e: u64) -> u64 {
    let w = if e & (W | COW_W) != 0 { COW_W } else { 0 };
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert(e & 0x07e0_0000_0000_0000u64 <= 0x07e0_0000_0000_0000u64) by (bit_vector);
    }
    let generation = ((e & GEN_MASK) + GEN_ONE) & GEN_MASK;
    let r = (e & !(W | COW_SOFT)) | COW | w | generation;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert((e & 0x07e0_0000_0000_0000u64) <= 0x07e0_0000_0000_0000u64)
            by (bit_vector);
        let g = (((e & 0x07e0_0000_0000_0000u64) + 0x20_0000_0000_0000u64) as u64) & 0x07e0_0000_0000_0000u64;
        assert(g == (((e & 0x07e0_0000_0000_0000u64) + 0x20_0000_0000_0000u64) as u64) & 0x07e0_0000_0000_0000u64
            ==> g != e & 0x07e0_0000_0000_0000u64) by (bit_vector);
        assert((w == 0x10_0000_0000_0000u64 || w == 0u64)
            && r == (e & !(2u64 | 0x07f0_0000_0000_0800u64)) | 0x800u64 | w | g
            && g & !0x07e0_0000_0000_0000u64 == 0u64
            ==> r & 2u64 == 0 && r & 0x800u64 != 0
                && r & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64
                && r & 0x60u64 == e & 0x60u64
                && (r & 0x10_0000_0000_0000u64 != 0) == (w != 0)
                && r & (1u64 | 4u64 | 0x8000_0000_0000_0000u64 | 0x200u64 | 0x80u64 | 0x100u64 | 0x400u64)
                    == e & (1u64 | 4u64 | 0x8000_0000_0000_0000u64 | 0x200u64 | 0x80u64 | 0x100u64 | 0x400u64)
                && r & 0x07e0_0000_0000_0000u64 == g
                && r & (1u64 | 2u64 | 4u64) != (1u64 | 2u64 | 4u64)) by (bit_vector);
        assert(g & !0x07e0_0000_0000_0000u64 == 0u64) by (bit_vector)
            requires g == (((e & 0x07e0_0000_0000_0000u64) + 0x20_0000_0000_0000u64) as u64) & 0x07e0_0000_0000_0000u64;
    }
    r
}

/// The writable private leaf that replaces a broken `FLAG_COW` leaf `e`,
/// mapping `frame` (the same frame when reused in place).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == break_spec(e, frame),
        r & 0x60u64 == e & 0x60u64,
        r & ADDR == frame & ADDR,
        r & W != 0,
        r & COW_SOFT == 0,
        r & (P | U | NX | SHARED | HUGE | G) == e & (P | U | NX | SHARED | HUGE | G),
))]
pub const fn cow_break_entry(e: u64, frame: u64) -> u64 {
    let r = (e & !(ADDR | COW_SOFT)) | (frame & ADDR) | W;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert(r == (e & !(0x000f_ffff_ffff_f000u64 | 0x07f0_0000_0000_0800u64))
                | (frame & 0x000f_ffff_ffff_f000u64) | 2u64
            ==> r & 0x000f_ffff_ffff_f000u64 == frame & 0x000f_ffff_ffff_f000u64
                && r & 0x60u64 == e & 0x60u64
                && r & 2u64 != 0 && r & 0x07f0_0000_0000_0800u64 == 0
                && r & (1u64 | 4u64 | 0x8000_0000_0000_0000u64 | 0x200u64 | 0x80u64 | 0x100u64)
                    == e & (1u64 | 4u64 | 0x8000_0000_0000_0000u64 | 0x200u64 | 0x80u64 | 0x100u64))
            by (bit_vector);
    }
    r
}

/// What a CoW write fault does with leaf `e` whose frame is (`shared`) or
/// is not referenced by another mapping. Pure: decided before any copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum CowStep {
    /// Already a writable user leaf (broken by another CPU): flush, retry.
    AlreadyWritable,
    /// Not a writable CoW leaf: a genuine protection fault.
    NotCow,
    /// Sole mapping left: this entry (same frame, W set) is installed.
    InPlace(u64),
    /// Still shared: copy into a fresh private frame, then install.
    Copy,
}

#[cfg(verus_keep_ghost)]
verus! {
/// Contract of [`cow_break_step`] (named so `cow_ledger_model` steps take
/// exactly the production decision).
pub open spec fn break_post(e: u64, shared: bool, r: CowStep) -> bool {
    match r {
        CowStep::AlreadyWritable => hw_writable(e),
        CowStep::NotCow => !hw_writable(e) && !cow_writable(e),
        CowStep::InPlace(n) => !hw_writable(e) && cow_writable(e) && !shared
            && n == break_spec(e, e & ADDR),
        CowStep::Copy => !hw_writable(e) && cow_writable(e) && shared,
    }
}
}

/// The decision `cow_fault` takes for leaf `e` (also Kani
/// `prove_cow_break_never_exposes_shared_frame`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures break_post(e, shared, r),
))]
pub const fn cow_break_step(e: u64, shared: bool) -> CowStep {
    if e & (P | W | U) == P | W | U {
        return CowStep::AlreadyWritable;
    }
    if e & (P | U | COW | COW_W) != P | U | COW | COW_W {
        return CowStep::NotCow;
    }
    if !shared {
        return CowStep::InPlace(cow_break_entry(e, e & ADDR));
    }
    CowStep::Copy
}

/// What fork does with PML4 slot `i` (entry `e`) of the parent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum RootSlot {
    /// Nothing to copy.
    Skip,
    /// Copy this entry into the child unchanged (kernel half, or the boot
    /// identity map in slot 0): supervisor-only.
    Kernel(u64),
    /// A user slot (0 or 1): share the PDPT (`pt_share::shared_link`, one
    /// `cowref` reference) or copy it.
    Link,
    /// A huge user mapping in a user slot: refuse the fork.
    Huge,
    /// A user mapping outside the two user slots: refuse the fork.
    Reject,
}

#[cfg(verus_keep_ghost)]
verus! {
/// Contract of [`root_slot`] (named so `cow_ledger_model` steps take
/// exactly the production decision).
pub open spec fn root_slot_post(i: usize, e: u64, r: RootSlot) -> bool {
    match r {
        RootSlot::Skip => e & P == 0 || (e & U == 0 && 1 <= i < KERNEL_HALF),
        RootSlot::Kernel(n) => n == e && e & P != 0 && n & U == 0
            && (i == 0 || i >= KERNEL_HALF),
        RootSlot::Link => i < USER_SLOTS && e & (P | U | HUGE) == (P | U),
        RootSlot::Huge => i < USER_SLOTS && e & (P | U | HUGE) == (P | U | HUGE),
        RootSlot::Reject => i >= USER_SLOTS && e & (P | U) == (P | U),
    }
}
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures root_slot_post(i, e, r),
))]
pub const fn root_slot(i: usize, e: u64) -> RootSlot {
    if e & (P | U) == P | U {
        if i >= USER_SLOTS {
            return RootSlot::Reject;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_k();
            assert(e & (1u64 | 4u64) == (1u64 | 4u64) ==> (e & 0x80u64 != 0
                ==> e & (1u64 | 4u64 | 0x80u64) == (1u64 | 4u64 | 0x80u64))
                && (e & 0x80u64 == 0 ==> e & (1u64 | 4u64 | 0x80u64) == (1u64 | 4u64))) by (bit_vector);
        }
        return if e & HUGE != 0 {
            RootSlot::Huge
        } else {
            RootSlot::Link
        };
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        assert(e & (1u64 | 4u64) != (1u64 | 4u64) && e & 1u64 != 0 ==> e & 4u64 == 0) by (bit_vector);
    }
    if e & P != 0 && (i == 0 || i >= KERNEL_HALF) {
        return RootSlot::Kernel(e);
    }
    RootSlot::Skip
}

#[cfg(verus_keep_ghost)]
verus! {
/// Contract of [`fork_copy_leaf`] (named for `cow_ledger_model`).
pub open spec fn copy_leaf_post(e: u64, child: u64, r: u64) -> bool {
    &&& r & ADDR == child
    &&& r & SHARED == 0
    &&& r & COW_SOFT == 0
    &&& r & (P | PROT_NONE | U) == e & (P | PROT_NONE | U)
    &&& r & W != 0 ==> e & (W | COW_W) != 0
}
}

/// The child's private copy of the live private-or-shared leaf `e`, mapping
/// the fresh frame `child` (`populate_slot` when it neither CoW-aliases nor
/// aliases): never `FLAG_SHARED` or CoW-marked, same presence, and writable
/// only if `e` had (logical) write permission.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires child & ADDR == child,
    ensures copy_leaf_post(e, child, r),
))]
pub const fn fork_copy_leaf(e: u64, child: u64) -> u64 {
    // A CoW leaf (from an earlier fork) copied eagerly is the child's own
    // frame: drop the CoW bits and restore its logical W. Never carry CoW
    // soft bits (stale generation, or bit 52 overloaded by other leaf
    // kinds) onto a private copy.
    let entry = if e & COW != 0 {
        cow_break_entry(e, child) & if e & COW_W != 0 { !0 } else { !W }
    } else {
        child | (e & !(ADDR | COW_SOFT))
    };
    let r = entry & !SHARED;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_k();
        let b = break_spec(e, child);
        assert(child & 0x000f_ffff_ffff_f000u64 == child
            && b == (e & !(0x000f_ffff_ffff_f000u64 | 0x07f0_0000_0000_0800u64))
                | (child & 0x000f_ffff_ffff_f000u64) | 2u64
            && (entry == (if e & 0x800u64 != 0 {
                    b & (if e & 0x10_0000_0000_0000u64 != 0 { !0u64 } else { !2u64 })
                } else {
                    child | (e & !(0x000f_ffff_ffff_f000u64 | 0x07f0_0000_0000_0800u64))
                }))
            && r == entry & !0x200u64
            ==> r & 0x000f_ffff_ffff_f000u64 == child && r & 0x200u64 == 0
                && r & 0x07f0_0000_0000_0800u64 == 0
                && r & (1u64 | 0x400u64 | 4u64) == e & (1u64 | 0x400u64 | 4u64)
                && (r & 2u64 != 0 ==> e & (2u64 | 0x10_0000_0000_0000u64) != 0))
            by (bit_vector);
    }
    r
}

/// What address-space teardown (`destroy`) does with entry `e` at slot `i`
/// of a level-`level` table (4 = PML4, 1 = page table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Teardown {
    /// Not ours (kernel half, absent, huge): touch nothing.
    Skip,
    /// A `FLAG_SHARED` leaf: drop its cache reference (`shared_refs`).
    Unshare(u64),
    /// A lazily shared table link: drop this link's `cowref` reference;
    /// only if it was the last, tear the subtree down.
    PutLink(u64),
    /// A private table: tear it down (and free it); at level 1 a private
    /// leaf frame: free it (`dealloc_frame`, which drops one `cowref`
    /// mapping and frees only the last).
    Private(u64),
}

#[cfg(verus_keep_ghost)]
verus! {
pub open spec fn shared_link_spec(e: u64) -> bool {
    e & W == 0 && e & (P | HUGE | COW) == (P | COW)
}

/// Contract of [`destroy_entry`] (named so the `cow_ledger_model` walker
/// takes exactly the production decision).
pub open spec fn destroy_post(level: usize, i: usize, e: u64, r: Teardown) -> bool {
    (level == 4 && (i >= KERNEL_HALF || e & U == 0) ==> r is Skip)
    && match r {
        Teardown::Skip => (level == 4 && (i >= KERNEL_HALF || e & U == 0))
            || (level == 1 && e & (P | PROT_NONE) == 0)
            || (level > 1 && (e & P == 0 || e & HUGE != 0)),
        Teardown::Unshare(a) => level == 1 && e & (P | PROT_NONE) != 0 && e & SHARED != 0
            && a == e & ADDR,
        Teardown::PutLink(a) => level > 1 && e & HUGE == 0 && shared_link_spec(e)
            && a == e & ADDR,
        Teardown::Private(a) => a == e & ADDR
            && (level == 1 ==> e & (P | PROT_NONE) != 0 && e & SHARED == 0)
            && (level > 1 ==> e & P != 0 && e & HUGE == 0 && !shared_link_spec(e)),
    }
}
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires 1 <= level <= 4,
    ensures destroy_post(level, i, e, r),
))]
pub const fn destroy_entry(level: usize, i: usize, e: u64) -> Teardown {
    if level == 4 && (i >= KERNEL_HALF || e & U == 0) {
        return Teardown::Skip;
    }
    if level == 1 {
        if e & (P | PROT_NONE) == 0 {
            return Teardown::Skip;
        }
        return if e & SHARED != 0 {
            Teardown::Unshare(e & ADDR)
        } else {
            Teardown::Private(e & ADDR)
        };
    }
    if e & P == 0 || e & HUGE != 0 {
        return Teardown::Skip;
    }
    if e & W == 0 && e & (P | HUGE | COW) == P | COW {
        Teardown::PutLink(e & ADDR)
    } else {
        Teardown::Private(e & ADDR)
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// The CoW rule of `freeze_gate::ImgSt`, from the production decisions.
/// Fork of a candidate leaf `e` whose frame has `extra` other mappings
/// (`cowref` count; `share_step` took one more): both address spaces hold
/// `m = mark_spec(e)`, which is not hardware-writable and maps the same
/// frame. A later write fault on either side, while the frame is still
/// shared (count > 0, true right after fork), copies; once it is the sole
/// mapping (count 0) it upgrades in place, same frame; without logical W it
/// is a protection fault, never writable.
pub proof fn lemma_fork_then_write(e: u64, shared: bool)
    requires
        e & (P | U | SHARED | HUGE | G) == (P | U),
    ensures
        !hw_writable(mark_spec(e)),
        mark_spec(e) & ADDR == e & ADDR,
        mark_spec(e) & (P | U) == (P | U),
        e & W != 0 ==> cow_writable(mark_spec(e)),
        cow_writable(mark_spec(e)) && !shared
            ==> break_spec(mark_spec(e), mark_spec(e) & ADDR) & ADDR == e & ADDR
                && hw_writable(break_spec(mark_spec(e), mark_spec(e) & ADDR)),
        !cow_writable(mark_spec(e)) ==> e & (W | COW_W) == 0,
{
    lemma_k();
    let m = mark_spec(e);
    let g = ((e & GEN_MASK) + GEN_ONE) as u64 & GEN_MASK;
    assert((e & 0x07e0_0000_0000_0000u64) <= 0x07e0_0000_0000_0000u64)
        by (bit_vector);
    assert(g & !0x07e0_0000_0000_0000u64 == 0u64) by (bit_vector)
        requires g == (((e & 0x07e0_0000_0000_0000u64) + 0x20_0000_0000_0000u64) as u64) & 0x07e0_0000_0000_0000u64;
    let w: u64 = if e & (W | COW_W) != 0 { COW_W } else { 0 };
    assert(m == (e & !(2u64 | 0x07f0_0000_0000_0800u64)) | 0x800u64 | w | g);
    assert((w == 0x10_0000_0000_0000u64 || w == 0u64) && (w != 0) == (e & (2u64 | 0x10_0000_0000_0000u64) != 0)
        && g & !0x07e0_0000_0000_0000u64 == 0u64
        && e & (1u64 | 4u64 | 0x200u64 | 0x80u64 | 0x100u64) == (1u64 | 4u64)
        && m == (e & !(2u64 | 0x07f0_0000_0000_0800u64)) | 0x800u64 | w | g
        ==> m & (1u64 | 2u64 | 4u64) != (1u64 | 2u64 | 4u64)
            && m & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64
            && m & (1u64 | 4u64) == (1u64 | 4u64)
            && (e & 2u64 != 0 ==> m & (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64)
                == (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64))
            && (m & (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64)
                != (1u64 | 4u64 | 0x800u64 | 0x10_0000_0000_0000u64)
                ==> e & (2u64 | 0x10_0000_0000_0000u64) == 0)) by (bit_vector);
    let b = break_spec(m, m & ADDR);
    assert(b == (m & !(0x000f_ffff_ffff_f000u64 | 0x07f0_0000_0000_0800u64))
            | ((m & 0x000f_ffff_ffff_f000u64) & 0x000f_ffff_ffff_f000u64) | 2u64);
    assert(m & (1u64 | 4u64) == (1u64 | 4u64));
    assert(b == (m & !(0x000f_ffff_ffff_f000u64 | 0x07f0_0000_0000_0800u64))
            | ((m & 0x000f_ffff_ffff_f000u64) & 0x000f_ffff_ffff_f000u64) | 2u64
        && m & (1u64 | 4u64) == (1u64 | 4u64)
        ==> b & 0x000f_ffff_ffff_f000u64 == m & 0x000f_ffff_ffff_f000u64
            && b & (1u64 | 2u64 | 4u64) == (1u64 | 2u64 | 4u64)) by (bit_vector);
}

/// A shared write after fork must copy. Given a fresh, representable frame
/// from the allocator, the writable user entry maps exactly that frame.
pub proof fn lemma_fork_then_copy(e: u64, claimed: u64)
    requires
        e & (P | U | SHARED | HUGE | G) == (P | U),
        e & (W | COW_W) != 0,
        claimed & ADDR == claimed,
        claimed != e & ADDR,
    ensures
        break_post(mark_spec(e), true, CowStep::Copy),
        break_spec(mark_spec(e), claimed) & ADDR == claimed,
        break_spec(mark_spec(e), claimed) & ADDR != e & ADDR,
        hw_writable(break_spec(mark_spec(e), claimed)),
        break_spec(mark_spec(e), claimed) & COW_SOFT == 0,
{
    lemma_fork_then_write(e, true);
    lemma_k();
    let m = mark_spec(e);
    let b = break_spec(m, claimed);
    assert(m & (1u64 | 4u64) == (1u64 | 4u64)
        && claimed & 0x000f_ffff_ffff_f000u64 == claimed
        && b == (m & !(0x000f_ffff_ffff_f000u64 | 0x07f0_0000_0000_0800u64))
            | (claimed & 0x000f_ffff_ffff_f000u64) | 2u64
        ==> b & 0x000f_ffff_ffff_f000u64 == claimed
            && b & (1u64 | 2u64 | 4u64) == (1u64 | 2u64 | 4u64)
            && b & 0x07f0_0000_0000_0800u64 == 0) by (bit_vector);
}

} // verus!
