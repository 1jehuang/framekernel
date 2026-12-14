//! Pure, safe core of x86_64 4-level paging and usercopy validation.
//!
//! This exact file is compiled by rustc into `hal` (as `paging::pt_core`,
//! re-exported from `paging`, `paging::walk` and `uaccess`) and verified by
//! Verus (`scripts/verify-verus.sh`, crate root `crates/hal/verus/pt_core.rs`).
//! Specs are attached with `cfg_attr(verus_keep_ghost, ...)`; the model and the
//! lemmas live in `verus!` blocks under `cfg(verus_keep_ghost)`, so a normal
//! build sees plain Rust and has no Verus dependency.
//!
//! Proved for every address, every table content and every sequence length
//! (no bounds, unlike the Kani harnesses, which stay as a second check):
//!
//! * `is_valid_user_range`: exactly `[USER_MIN, USER_MAX)`, no wrap.
//! * usercopy: the permission reader and the copy run only on canonical user
//!   pages/ranges, `Ok` means every page of the span was accepted, and the
//!   fault fixup (`fault::recovery_target`) has its exact contract.
//! * walk/map/unmap (`leaf_entry_in`, `map_4k_soft_in`, `unmap_4k_entry_in`):
//!   exact cell-level effect, W^X and "U only in the user range" for every
//!   installed leaf, the tree invariant is inductive, every other page's
//!   mapping is unchanged, and a user-half operation on root A changes no
//!   entry the MMU reads under any root B whose tables are disjoint from A's
//!   user half (also inductive).
//!
//! Trusted: the `TableMemory` implementation honours its spec (the x86 backend
//! reads/writes identity-mapped table frames; `alloc_table` returns a zeroed
//! frame no table already uses).
#![cfg_attr(
    not(any(test, kani, target_os = "uefi", target_os = "none")),
    allow(dead_code)
)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Inclusive lower bound of Ring 3 user virtual addresses: Linux's default
/// `vm.mmap_min_addr` (64 KiB), so page 0 and the low 64 KiB stay unmapped.
/// The kernel lives only in the kernel half (PML4[256..511]) on every boot
/// path, so the whole lower half from here up is user space.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const USER_MIN: u64 = 0x0000_0000_0001_0000;

/// Exclusive upper bound of canonical user virtual addresses on x86_64
/// (Linux `TASK_SIZE`: one guard page below the canonical hole).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const USER_MAX: u64 = 0x0000_7FFF_FFFF_F000;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_PRESENT: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_WRITABLE: u64 = 1 << 1;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_USER: u64 = 1 << 2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_HUGE: u64 = 1 << 7;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_NO_EXECUTE: u64 = 1 << 63;
/// Software (AVL) bit: leaf frame is owned by a cross-address-space cache, not
/// by this page table. Teardown and `unmap_owned_4k` never free such frames.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_SHARED: u64 = 1 << 9;
/// Software (AVL) bit: a user leaf made inaccessible by `mprotect(PROT_NONE)`.
/// The hardware Present bit is clear (every user and kernel access faults and
/// `lookup_in` reports no translation, so usercopy returns EFAULT), but the
/// entry keeps its frame, which this table still owns: teardown, unmap, move,
/// fork and re-protect treat it as a live leaf. Never set on table entries.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_PROT_NONE: u64 = 1 << 10;
/// Software (AVL) bit: fork copy-on-write (P2.4). The leaf's private frame
/// may be mapped by other address spaces too (`cowref` counts the extra
/// mappings), so the hardware Writable bit is clear. A write fault breaks the
/// share in `cow_fault`: reuse in place if no other mapping remains, else
/// copy. The frame is still owned by this table for teardown (freeing goes
/// through `cowref::put`). Never set together with `FLAG_SHARED`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_COW: u64 = 1 << 11;
/// Ignored bit 52: the logical (VMA) write permission of a `FLAG_COW` leaf,
/// whose hardware Writable bit is clear. Only meaningful with `FLAG_COW`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_COW_W: u64 = 1 << 52;
/// Ignored bit 52 on a `FLAG_SHARED` leaf. OVERLOADED: the same bit is
/// `FLAG_COW_W` on a `FLAG_COW` leaf. The two never coexist (`FLAG_COW` is
/// never set with `FLAG_SHARED`, see [`soft_bits_admitted`]), so readers must
/// test it together with `FLAG_SHARED` (here) or `FLAG_COW` (CoW). The frame is a writable
/// `MAP_SHARED` anonymous page (`mm::ShmOwner`), not a read-only
/// CAS cache frame. Only such leaves may be `FLAG_SHARED` and writable; fork
/// aliases them (one more reference, W kept, never CoW-marked).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const FLAG_SHM: u64 = 1 << 52;
/// Ignored bits 53..=58: a generation bumped on every fork write-protect of a
/// `FLAG_COW` leaf, so a fault's compare-exchange against an entry read before
/// a concurrent fork shared the frame again fails instead of re-enabling W
/// (the ABA a no-op re-mark would allow).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const COW_GEN_MASK: u64 = 0x3f << 53;
/// All software bits a `FLAG_COW` leaf may carry.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const COW_SOFT: u64 = FLAG_COW | FLAG_COW_W | COW_GEN_MASK;
/// Physical-address field of a table or leaf entry.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ADDR: u64 = 0x000f_ffff_ffff_f000;
/// First PML4 slot of the kernel half.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const KERNEL_HALF_SLOT: usize = 256;

/// Linux `EFAULT` errno value.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EFAULT: i64 = 14;
#[cfg_attr(verus_keep_ghost, verus_verify)]
const PAGE_SIZE: u64 = 4096;

#[cfg(any(test, kani, target_os = "uefi", target_os = "none", verus_keep_ghost))]
pub(crate) mod fault {
    //! Instruction-scoped usercopy fault classification. No mutable recovery slot is
    //! shared across CPUs or nested calls. A trusted assembly site identifies the
    //! only instruction whose ordinary user-address data faults may be recovered.
    use super::{USER_MAX, USER_MIN};
    #[cfg(verus_keep_ghost)]
    use vstd::prelude::*;

    #[derive(Clone, Copy)]
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    pub(crate) struct FaultSite {
        pub fault_ip: u64,
        pub recovery_ip: u64,
        pub write: bool,
    }

    /// Only ordinary not-present/protection *data* faults from the exact kernel copy
    /// instruction qualify. Reserved-bit, instruction-fetch, PK, shadow-stack and
    /// other extended faults remain bugs for the normal exception path to handle.
    /// Site addresses are trusted linker-derived metadata, not userspace input.
    /// Verus proves the exact contract below (unbounded, every input).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == if site.fault_ip != 0 && site.recovery_ip != 0 && site.fault_ip != site.recovery_ip
                && rip == site.fault_ip && cs & 3 == 0
                && (error == (if site.write { 2u64 } else { 0u64 }) || error == (if site.write { 3u64 } else { 1u64 }))
                && USER_MIN <= fault_addr && fault_addr < USER_MAX
            { Some(site.recovery_ip) } else { None }))]
    pub(crate) fn recovery_target(
        site: FaultSite,
        rip: u64,
        cs: u64,
        error: u64,
        fault_addr: u64,
    ) -> Option<u64> {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert((error & !3u64 == 0) == (error <= 3)) by (bit_vector);
            assert(error <= 3 ==> ((error & 2 != 0) == (error == 2 || error == 3))) by (bit_vector);
        }
        if site.fault_ip == 0
            || site.recovery_ip == 0
            || site.fault_ip == site.recovery_ip
            || rip != site.fault_ip
            || cs & 3 != 0
            || error & !3 != 0
            || (error & 2 != 0) != site.write
            || fault_addr < USER_MIN
            || fault_addr >= USER_MAX
        {
            return None;
        }
        Some(site.recovery_ip)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn only_matching_kernel_copy_data_faults_are_recovered() {
            for write in [false, true] {
                let site = FaultSite {
                    fault_ip: 0x1000,
                    recovery_ip: 0x2000,
                    write,
                };
                for error in 0..256 {
                    let expected = error <= 3 && (error & 2 != 0) == write;
                    assert_eq!(
                        recovery_target(site, 0x1000, 8, error, USER_MIN).is_some(),
                        expected
                    );
                }
                assert_eq!(
                    recovery_target(site, 0x1001, 8, u64::from(write) * 2, USER_MIN),
                    None
                );
                assert_eq!(
                    recovery_target(site, 0x1000, 0x23, u64::from(write) * 2, USER_MIN),
                    None
                );
                for addr in [0, USER_MIN - 1, USER_MAX, u64::MAX] {
                    assert_eq!(
                        recovery_target(site, 0x1000, 8, u64::from(write) * 2, addr),
                        None
                    );
                }
            }
        }

        #[test]
        fn invalid_fixup_metadata_never_redirects() {
            for (fault_ip, recovery_ip) in [(0, 0x2000), (0x1000, 0), (0x1000, 0x1000)] {
                let site = FaultSite {
                    fault_ip,
                    recovery_ip,
                    write: false,
                };
                assert_eq!(recovery_target(site, fault_ip, 8, 0, USER_MIN), None);
            }
        }
    }

    #[cfg(kani)]
    mod proofs {
        use super::*;

        #[kani::proof]
        fn fixup_decision_exact_contract() {
            let site = FaultSite {
                fault_ip: kani::any(),
                recovery_ip: kani::any(),
                write: kani::any(),
            };
            let rip: u64 = kani::any();
            let cs: u64 = kani::any();
            let error: u64 = kani::any();
            let addr: u64 = kani::any();
            let permitted = site.fault_ip != 0
                && site.recovery_ip != 0
                && site.fault_ip != site.recovery_ip
                && rip == site.fault_ip
                && cs % 4 == 0
                && (error == u64::from(site.write) * 2 || error == u64::from(site.write) * 2 + 1)
                && addr >= USER_MIN
                && addr < USER_MAX;
            assert_eq!(
                recovery_target(site, rip, cs, error, addr),
                if permitted {
                    Some(site.recovery_ip)
                } else {
                    None
                }
            );
        }

        #[kani::proof]
        fn fixup_cannot_redirect_other_faults_or_choose_user_target() {
            let rip: u64 = kani::any();
            let cs: u64 = kani::any();
            let error: u64 = kani::any();
            let addr: u64 = kani::any();
            // Actual site metadata points into kernel text. This harness establishes
            // classification only; linker correctness and iretq/assembly are trusted.
            let site = FaultSite {
                fault_ip: 0x1000,
                recovery_ip: 0x2000,
                write: kani::any(),
            };
            if let Some(target) = recovery_target(site, rip, cs, error, addr) {
                assert_eq!(rip, 0x1000);
                assert_eq!(cs & 3, 0);
                assert_eq!(error & !3, 0);
                assert_eq!(error & 2 != 0, site.write);
                assert!(addr >= USER_MIN && addr < USER_MAX);
                assert_eq!(target, 0x2000);
                assert!(target < USER_MIN);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Specification model.
// ---------------------------------------------------------------------------
#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn user_range_spec(p: u64, len: usize) -> bool {
    if len == 0 {
        USER_MIN <= p < USER_MAX
    } else {
        USER_MIN <= p && p + len <= USER_MAX
    }
}

/// Page-table index of `va` at level `k` (0 = PML4 .. 3 = PT).
pub open spec fn sidx(va: u64, k: int) -> usize {
    if k <= 0 {
        ((va >> 39u64) & 0x1ffu64) as usize
    } else if k == 1 {
        ((va >> 30u64) & 0x1ffu64) as usize
    } else if k == 2 {
        ((va >> 21u64) & 0x1ffu64) as usize
    } else {
        ((va >> 12u64) & 0x1ffu64) as usize
    }
}

/// `a` and `b` select the same entries at levels `0..k`.
pub open spec fn same_prefix(a: u64, b: u64, k: int) -> bool {
    forall|j: int| 0 <= j < k ==> #[trigger] sidx(a, j) == sidx(b, j)
}

/// The table an upper-level entry links to (present, not a huge leaf).
pub open spec fn next_table(e: u64) -> Option<u64> {
    if e & FLAG_PRESENT != 0 && e & FLAG_HUGE == 0 {
        Some(e & ADDR)
    } else {
        None
    }
}

/// The table the MMU reads at level `k` (0..=3) when translating `va` under `root`.
pub(crate) open spec fn tbl<M: TableMemory>(m: M, root: u64, va: u64, k: int) -> Option<u64>
    decreases k,
{
    if k <= 0 {
        Some(root)
    } else {
        match tbl(m, root, va, k - 1) {
            Some(t) => next_table(m.entry(t, sidx(va, k - 1))),
            None => None,
        }
    }
}

pub open spec fn live(e: u64) -> bool {
    e & (FLAG_PRESENT | FLAG_PROT_NONE) != 0
}

/// The live 4 KiB leaf entry mapping `va`, if any.
pub(crate) open spec fn view<M: TableMemory>(m: M, root: u64, va: u64) -> Option<u64> {
    match tbl(m, root, va, 3) {
        Some(t) => if live(m.entry(t, sidx(va, 3))) { Some(m.entry(t, sidx(va, 3))) } else { None },
        None => None,
    }
}

/// Entry read at level `k` on the walk of `va` (what the MMU sees).
pub(crate) open spec fn pe<M: TableMemory>(m: M, root: u64, va: u64, k: int) -> Option<u64> {
    match tbl(m, root, va, k) {
        Some(t) => Some(m.entry(t, sidx(va, k))),
        None => None,
    }
}

/// Tree invariant of one root: every reachable table is owned, and a table
/// is reached at exactly one level by exactly one index prefix.
pub(crate) open spec fn wf<M: TableMemory>(m: M, root: u64) -> bool {
    &&& m.allocated(root)
    &&& forall|va: u64, k: int| 0 <= k <= 3 && #[trigger] tbl(m, root, va, k) is Some
        ==> m.allocated(tbl(m, root, va, k).unwrap())
    &&& forall|a: u64, b: u64, ka: int, kb: int|
        0 <= ka <= 3 && 0 <= kb <= 3 && #[trigger] tbl(m, root, a, ka) is Some
            && tbl(m, root, a, ka) == #[trigger] tbl(m, root, b, kb)
        ==> ka == kb && same_prefix(a, b, ka)
}

/// A table is on the walk of `va` at some level.
pub(crate) open spec fn on_path<M: TableMemory>(m: M, root: u64, va: u64, t: u64) -> bool {
    exists|k: int| 0 <= k <= 3 && #[trigger] tbl(m, root, va, k) == Some(t)
}

/// Cell `(t, i)` is the one the walk of `va` reads at level `k` (`k <= kmax`).
pub(crate) open spec fn path_cell<M: TableMemory>(m: M, root: u64, va: u64, t: u64, i: usize, kmax: int) -> bool {
    exists|k: int| 0 <= k <= kmax && #[trigger] tbl(m, root, va, k) == Some(t) && i == sidx(va, k)
}

/// The effect of one walk-and-update of `va` under `root` (map or unmap),
/// relating memory before (`o`) and after (`f`). `kmax` is the deepest
/// level whose cell may have been written (3 when the leaf may change).
pub(crate) open spec fn path_effect<M: TableMemory>(o: M, f: M, root: u64, va: u64, kmax: int) -> bool {
    // Ownership only grows.
    &&& forall|t: u64| #[trigger] o.allocated(t) ==> f.allocated(t)
    // The old walk is kept (links are only added or have U promoted).
    &&& forall|k: int| 0 <= k <= 3 && #[trigger] tbl(o, root, va, k) is Some
            ==> tbl(f, root, va, k) == tbl(o, root, va, k)
    // Each table on the new walk was on the old walk, or is a fresh table
    // linked where the old walk had none.
    &&& forall|k: int| 0 <= k <= 3 && #[trigger] tbl(f, root, va, k) is Some ==> (
            (tbl(o, root, va, k) == tbl(f, root, va, k) && o.allocated(tbl(f, root, va, k).unwrap()))
            || (tbl(o, root, va, k) is None && !o.allocated(tbl(f, root, va, k).unwrap())
                && f.allocated(tbl(f, root, va, k).unwrap())))
    // The new walk visits distinct tables.
    &&& forall|k1: int, k2: int| 0 <= k1 <= 3 && 0 <= k2 <= 3 && #[trigger] tbl(f, root, va, k1) is Some
            && tbl(f, root, va, k1) == #[trigger] tbl(f, root, va, k2) ==> k1 == k2
    // Only cells on the new walk (levels <= kmax) changed among owned tables.
    &&& forall|t: u64, i: usize| #[trigger] f.entry(t, i) != o.entry(t, i) && o.allocated(t)
            ==> path_cell(f, root, va, t, i, kmax)
    // Fresh tables are zero except on the new walk.
    &&& forall|t: u64, i: usize| !o.allocated(t) && f.allocated(t) && #[trigger] f.entry(t, i) != 0
            ==> path_cell(f, root, va, t, i, kmax)
}

/// Every table `b` reaches is off the walk of `va` under `a` (incl. root `a`).
pub(crate) open spec fn off_path<M: TableMemory>(m: M, a: u64, va: u64, b: u64) -> bool {
    forall|v: u64, k: int, j: int| 0 <= k <= 3 && 0 <= j <= 3 && #[trigger] tbl(m, b, v, k) is Some
        ==> tbl(m, b, v, k) != #[trigger] tbl(m, a, va, j)
}

/// Root `a`'s user half (PML4 slots < 256, and `a` itself) shares no table
/// with anything root `b` reaches.
pub(crate) open spec fn user_half_disjoint<M: TableMemory>(m: M, a: u64, b: u64) -> bool {
    forall|va: u64| sidx(va, 0) < KERNEL_HALF_SLOT ==> #[trigger] off_path(m, a, va, b)
}

/// Every entry the MMU reads under `b` is the same in `o` and `f`.
pub(crate) open spec fn mmu_view_same<M: TableMemory>(o: M, f: M, b: u64) -> bool {
    forall|v: u64, k: int| 0 <= k <= 3 ==> #[trigger] pe(f, b, v, k) == pe(o, b, v, k)
}

/// Security properties of an installed 4 KiB leaf at `va`: W^X, U only in
/// the user range, never a supervisor leaf in the user half (P0.4).
pub open spec fn leaf_ok(e: u64, va: u64) -> bool {
    &&& !(e & FLAG_WRITABLE != 0 && e & FLAG_NO_EXECUTE == 0)
    &&& e & FLAG_USER != 0 ==> user_range_spec(va & !0xfffu64, 4096)
    &&& (e & FLAG_USER == 0 && live(e)) ==> (va & !0xfffu64) >= 0x0000_8000_0000_0000u64
}

/// All installed leaves under `root` satisfy [`leaf_ok`].
pub(crate) open spec fn leaves_ok<M: TableMemory>(m: M, root: u64) -> bool {
    forall|va: u64| #[trigger] view(m, root, va) is Some ==> leaf_ok(view(m, root, va).unwrap(), va)
}

// ----- lemmas -----

pub proof fn lemma_sidx_bound(va: u64, k: int)
    ensures sidx(va, k) < 512,
{
    assert(((va >> 39u64) & 0x1ffu64) < 512) by (bit_vector);
    assert(((va >> 30u64) & 0x1ffu64) < 512) by (bit_vector);
    assert(((va >> 21u64) & 0x1ffu64) < 512) by (bit_vector);
    assert(((va >> 12u64) & 0x1ffu64) < 512) by (bit_vector);
}

/// The walk to level `k` depends only on the first `k` indices.
pub(crate) proof fn lemma_prefix_det<M: TableMemory>(m: M, root: u64, a: u64, b: u64, k: int)
    requires 0 <= k <= 4, same_prefix(a, b, k),
    ensures tbl(m, root, a, k) == tbl(m, root, b, k),
    decreases k,
{
    if k > 0 {
        assert(same_prefix(a, b, k - 1));
        lemma_prefix_det(m, root, a, b, k - 1);
        assert(sidx(a, k - 1) == sidx(b, k - 1));
    }
}

/// Walks of other prefixes are untouched by a path update.
pub(crate) proof fn lemma_other<M: TableMemory>(o: M, f: M, root: u64, va: u64, v: u64, kmax: int, k: int)
    requires
        wf(o, root), path_effect(o, f, root, va, kmax), 0 <= k <= 3, 0 <= kmax <= 3,
        !same_prefix(v, va, k),
    ensures
        tbl(f, root, v, k) == tbl(o, root, v, k),
        tbl(f, root, v, k) is Some ==> o.allocated(tbl(f, root, v, k).unwrap()),
    decreases k,
{
    let k1 = k - 1;
    if same_prefix(v, va, k1) {
        // Diverges exactly at level k1.
        lemma_prefix_det(f, root, v, va, k1);
        lemma_prefix_det(o, root, v, va, k1);
        assert(sidx(v, k1) != sidx(va, k1));
        match tbl(f, root, va, k1) {
            None => {
                // The new walk of va stopped earlier, so did the old walk of v?
                // tbl(f, va, k1) None ==> tbl(o, va, k1) None too (fresh links only extend).
                lemma_none_stays_none(o, f, root, va, kmax, k1);
            },
            Some(t) => {
                if o.allocated(t) {
                    assert(tbl(o, root, va, k1) == Some(t));
                    // The cell (t, sidx(v, k1)) is not on the new walk of va.
                    if f.entry(t, sidx(v, k1)) != o.entry(t, sidx(v, k1)) {
                        let kk = choose|kk: int| 0 <= kk <= kmax && #[trigger] tbl(f, root, va, kk) == Some(t) && sidx(v, k1) == sidx(va, kk);
                        assert(tbl(f, root, va, k1) == tbl(f, root, va, kk));
                    }
                    lemma_wf_tables_allocated(o, root, v, k);
                } else {
                    // Fresh: zero off the walk, and the old walk had nothing here.
                    assert(tbl(o, root, va, k1) is None);
                    if f.entry(t, sidx(v, k1)) != 0 {
                        let kk = choose|kk: int| 0 <= kk <= kmax && #[trigger] tbl(f, root, va, kk) == Some(t) && sidx(v, k1) == sidx(va, kk);
                        assert(tbl(f, root, va, k1) == tbl(f, root, va, kk));
                    }
                    assert(next_table(0) is None) by (bit_vector);
                }
            },
        }
    } else {
        lemma_other(o, f, root, va, v, kmax, k1);
        match tbl(o, root, v, k1) {
            None => {},
            Some(t) => {
                assert(o.allocated(t));
                if f.entry(t, sidx(v, k1)) != o.entry(t, sidx(v, k1)) {
                    let kk = choose|kk: int| 0 <= kk <= kmax && #[trigger] tbl(f, root, va, kk) == Some(t) && sidx(v, k1) == sidx(va, kk);
                    // t on old walk of va at level kk (t is owned, so not fresh).
                    assert(tbl(o, root, va, kk) == Some(t));
                    // Tree: same table only at the same level and prefix.
                    assert(k1 == kk && same_prefix(v, va, k1));
                }
                lemma_wf_tables_allocated(o, root, v, k);
            },
        }
    }
}

pub(crate) proof fn lemma_wf_tables_allocated<M: TableMemory>(m: M, root: u64, v: u64, k: int)
    requires wf(m, root), 0 <= k <= 3,
    ensures tbl(m, root, v, k) is Some ==> m.allocated(tbl(m, root, v, k).unwrap()),
{
}

/// If the new walk of `va` stops by level `k`, so did the old one.
pub(crate) proof fn lemma_none_stays_none<M: TableMemory>(o: M, f: M, root: u64, va: u64, kmax: int, k: int)
    requires path_effect(o, f, root, va, kmax), 0 <= k <= 3,
        tbl(f, root, va, k) is None,
    ensures tbl(o, root, va, k) is None,
{
    assert(tbl(o, root, va, k) is Some ==> tbl(f, root, va, k) == tbl(o, root, va, k));
}

} // verus!

// ---------------------------------------------------------------------------
// Address and flag admission.
// ---------------------------------------------------------------------------

/// Validate that `[user_ptr, user_ptr + len)` lies strictly within canonical Ring 3 user memory
/// (`[USER_MIN, USER_MAX)`), never overlapping the kernel half.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == user_range_spec(user_ptr, len)))]
pub fn is_valid_user_range(user_ptr: u64, len: usize) -> bool {
    if len == 0 {
        return USER_MIN <= user_ptr && user_ptr < USER_MAX;
    }
    if user_ptr < USER_MIN {
        return false;
    }
    match user_ptr.checked_add(len as u64) {
        Some(end) => end <= USER_MAX,
        None => false,
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (addr <= 0x0000_7fff_ffff_ffffu64 || addr >= 0xffff_8000_0000_0000u64)))]
pub(crate) const fn is_canonical_address(addr: u64) -> bool {
    addr <= 0x0000_7fff_ffff_ffff || addr >= 0xffff_8000_0000_0000
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == sidx(vaddr, 0), r < 512))]
pub const fn p4_index(vaddr: u64) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_sidx_bound(vaddr, 0); }
    ((vaddr >> 39) & 0x1FF) as usize
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == sidx(vaddr, 1), r < 512))]
pub const fn p3_index(vaddr: u64) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_sidx_bound(vaddr, 1); }
    ((vaddr >> 30) & 0x1FF) as usize
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == sidx(vaddr, 2), r < 512))]
pub const fn p2_index(vaddr: u64) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_sidx_bound(vaddr, 2); }
    ((vaddr >> 21) & 0x1FF) as usize
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == sidx(vaddr, 3), r < 512))]
pub const fn p1_index(vaddr: u64) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_sidx_bound(vaddr, 3); }
    ((vaddr >> 12) & 0x1FF) as usize
}

/// A live 4 KiB leaf: hardware-present, or a PROT_NONE leaf holding a frame.
/// Only meaningful for level-1 entries (tables never carry `FLAG_PROT_NONE`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == live(e)))]
pub const fn leaf_live(e: u64) -> bool {
    e & (FLAG_PRESENT | FLAG_PROT_NONE) != 0
}

/// Software leaf bits `map_4k_soft_in` admits for a leaf with hardware
/// `flags`: CoW never with `FLAG_SHARED` or W; `FLAG_SHM` only with
/// `FLAG_SHARED`; a writable `FLAG_SHARED` leaf only with `FLAG_SHM` (the CAS
/// read-only invariant).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r ==> soft & !(FLAG_SHARED | COW_SOFT) == 0,
    r == (soft & !(FLAG_SHARED | COW_SOFT) == 0 &&
        (if soft & FLAG_SHARED != 0 {
            soft & (FLAG_COW | COW_GEN_MASK) == 0
                && (flags & FLAG_WRITABLE == 0 || soft & FLAG_SHM != 0)
        } else {
            soft & FLAG_COW == 0 || flags & FLAG_WRITABLE == 0
        })),
))]
pub const fn soft_bits_admitted(soft: u64, flags: u64) -> bool {
    let shared = soft & FLAG_SHARED != 0;
    if soft & !(FLAG_SHARED | COW_SOFT) != 0 {
        return false;
    }
    if shared {
        // FLAG_SHM aliases FLAG_COW_W; any other CoW bit is refused.
        soft & (FLAG_COW | COW_GEN_MASK) == 0
            && (flags & FLAG_WRITABLE == 0 || soft & FLAG_SHM != 0)
    } else {
        soft & FLAG_COW == 0 || flags & FLAG_WRITABLE == 0
    }
}

/// Only read-only cache leaves may return a non-owning handle after the
/// reference drop. Bit 52 denotes anonymous SHM even if currently read-only.
/// Reject inconsistent writable or CoW encodings independently of admission.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == (e & FLAG_SHARED != 0 && e & FLAG_SHM == 0 && e & FLAG_WRITABLE == 0
        && e & FLAG_COW == 0 && e & COW_GEN_MASK == 0),
))]
pub const fn hands_out_shared(e: u64) -> bool {
    let eligible = e & FLAG_SHARED != 0 && e & (COW_SOFT | FLAG_WRITABLE) == 0;
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        assert((e & (COW_SOFT | FLAG_WRITABLE) == 0) == (e & FLAG_SHM == 0
            && e & FLAG_WRITABLE == 0 && e & FLAG_COW == 0 && e & COW_GEN_MASK == 0)) by(bit_vector);
    }
    eligible
}

/// Page mapping flags with explicit W^X check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct PageFlags(pub u64);

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl PageFlags {
    pub const KERNEL_RW: Self = Self(FLAG_PRESENT | FLAG_WRITABLE | FLAG_NO_EXECUTE);
    pub const KERNEL_RO: Self = Self(FLAG_PRESENT | FLAG_NO_EXECUTE);
    pub const USER_RX: Self = Self(FLAG_PRESENT | FLAG_USER);
    pub const USER_RW: Self = Self(FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE);
    pub const USER_RO: Self = Self(FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE);
    /// PROT_NONE leaf: not present to the MMU, frame retained.
    pub const USER_NONE: Self = Self(FLAG_PROT_NONE | FLAG_USER | FLAG_NO_EXECUTE);

    /// Returns true if both writable and executable (violates W^X).
    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r == (self.0 & FLAG_WRITABLE != 0 && self.0 & FLAG_NO_EXECUTE == 0)))]
    pub const fn is_wx_violation(self) -> bool {
        (self.0 & FLAG_WRITABLE) != 0 && (self.0 & FLAG_NO_EXECUTE) == 0
    }
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn user_none_bits() -> u64 { FLAG_PROT_NONE | FLAG_USER | FLAG_NO_EXECUTE }

/// The leaf `checked_leaf_4k` builds when it admits the request.
pub open spec fn leaf_spec(frame: u64, flags: u64) -> u64 {
    if flags == user_none_bits() { frame | flags } else { frame | flags | FLAG_PRESENT }
}

/// The flag constants as the literals `bit_vector` proofs use.
pub proof fn lemma_consts()
    ensures
        FLAG_PRESENT == 1u64, FLAG_WRITABLE == 2u64, FLAG_USER == 4u64, FLAG_HUGE == 0x80u64,
        FLAG_NO_EXECUTE == 1u64 << 63, FLAG_PROT_NONE == 1u64 << 10, FLAG_SHARED == 1u64 << 9,
        FLAG_COW == 1u64 << 11,
        ADDR == 0x000f_ffff_ffff_f000u64,
        FLAG_PRESENT | FLAG_PROT_NONE == 1u64 | (1u64 << 10),
        user_none_bits() == (1u64 << 10 | 1u64 << 2 | 1u64 << 63),
        FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE | FLAG_PROT_NONE
            == (1u64 | 2u64 | 4u64 | (1u64 << 63) | (1u64 << 10)),
        FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE == (1u64 | 2u64 | 4u64 | (1u64 << 63)),
        COW_SOFT == (1u64 << 11) | (1u64 << 52) | (0x3fu64 << 53),
        FLAG_SHARED | COW_SOFT == (1u64 << 9) | (1u64 << 11) | (1u64 << 52) | (0x3fu64 << 53),
{
    assert((1u64 << 9) | ((1u64 << 11) | (1u64 << 52) | (0x3fu64 << 53))
        == (1u64 << 9) | (1u64 << 11) | (1u64 << 52) | (0x3fu64 << 53)) by (bit_vector);
    assert(1u64 << 0 == 1u64) by (bit_vector);
    assert(1u64 << 1 == 2u64) by (bit_vector);
    assert(1u64 << 2 == 4u64) by (bit_vector);
    assert(1u64 << 7 == 0x80u64) by (bit_vector);
    assert(FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE == (1u64 | 2u64 | 4u64 | (1u64 << 63))) by (bit_vector);
}

pub proof fn lemma_aligned_page(va: u64)
    requires va & 4095 == 0,
    ensures va & !0xfffu64 == va,
{
    assert(va & 4095 == 0 ==> va & !0xfffu64 == va) by (bit_vector);
}

} // verus!

/// Admission policy for the ordinary 4 KiB mapper, before any table mutation.
/// This prevents malformed addresses/flags from selecting an unintended leaf.
/// It does not establish physical ownership or the CPU's MAXPHYADDR capability.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Ok ==> r->Ok_0 == leaf_spec(frame, flags.0),
        r is Ok ==> leaf_ok(r->Ok_0, vaddr),
        r is Ok ==> live(r->Ok_0),
        r is Ok ==> r->Ok_0 & ADDR == frame && frame != 0,
        r is Ok ==> vaddr & 4095 == 0,
        r is Ok ==> (vaddr <= 0x0000_7fff_ffff_ffffu64 || vaddr >= 0xffff_8000_0000_0000u64),
        r is Ok ==> (flags.0 & FLAG_USER != 0 ==> user_range_spec(vaddr, 4096)),
        r is Ok ==> flags.0 & !(FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE | FLAG_PROT_NONE) == 0,
))]
pub(crate) fn checked_leaf_4k(
    vaddr: u64,
    frame: u64,
    flags: PageFlags,
) -> Result<u64, &'static str> {
    const SUPPORTED: u64 = FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER | FLAG_NO_EXECUTE;
    if !is_canonical_address(vaddr) || vaddr & 4095 != 0 {
        return Err("noncanonical or unaligned 4K virtual address");
    }
    if frame == 0 || frame & ADDR != frame {
        return Err("invalid 4K physical address encoding");
    }
    #[cfg(verus_keep_ghost)]
    proof! { lemma_aligned_page(vaddr); lemma_consts(); }
    if flags.0 == PageFlags::USER_NONE.0 {
        // The only admitted non-present leaf: exactly PROT_NONE|USER|NX.
        if !is_valid_user_range(vaddr, 4096) {
            return Err("user mapping outside supported user range");
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let f = flags.0;
            assert(frame & 0x000f_ffff_ffff_f000u64 == frame && f == (1u64 << 10 | 1u64 << 2 | 1u64 << 63)
                ==> (frame | f) & 0x000f_ffff_ffff_f000u64 == frame
                    && (frame | f) & 2 == 0 && (frame | f) & 4 != 0 && (frame | f) & (1u64 << 10) != 0
                    && (frame | f) & (1u64 << 63) != 0
                    && f & !(1u64 | 2u64 | 4u64 | (1u64 << 63) | (1u64 << 10)) == 0
                    && (frame | f) & (1u64 | (1u64 << 10)) != 0) by (bit_vector);
        }
        return Ok(frame | flags.0);
    }
    if flags.0 & !SUPPORTED != 0 || flags.is_wx_violation() {
        return Err("unsupported or W^X-violating 4K flags");
    }
    if flags.0 & FLAG_USER != 0 && !is_valid_user_range(vaddr, 4096) {
        return Err("user mapping outside supported user range");
    }
    // P0.4 usercopy invariant: the lower half is user space only. A present
    // supervisor leaf there would let a CPL0 copy (no SMAP fault on U=0)
    // silently reach a kernel frame after the user-range walk validated it.
    if flags.0 & FLAG_USER == 0 && vaddr < 0x0000_8000_0000_0000 {
        return Err("supervisor mapping in the user half");
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        let f = flags.0;
        assert(frame & 0x000f_ffff_ffff_f000u64 == frame && f & !(1u64 | 2u64 | 4u64 | (1u64 << 63)) == 0
            ==> (frame | f | 1u64) & 0x000f_ffff_ffff_f000u64 == frame
                && ((frame | f | 1u64) & 2 != 0) == (f & 2 != 0)
                && ((frame | f | 1u64) & 4 != 0) == (f & 4 != 0)
                && ((frame | f | 1u64) & (1u64 << 63) != 0) == (f & (1u64 << 63) != 0)
                && (frame | f | 1u64) & 1 != 0
                && (frame | f | 1u64) & (1u64 | (1u64 << 10)) != 0
                && f & !(1u64 | 2u64 | 4u64 | (1u64 << 63) | (1u64 << 10)) == 0) by (bit_vector);
        assert(f & !(1u64 | 2u64 | 4u64 | (1u64 << 63)) == 0 ==> f != (1u64 << 10 | 1u64 << 2 | 1u64 << 63)) by (bit_vector);
    }
    Ok(frame | flags.0 | FLAG_PRESENT)
}

// ---------------------------------------------------------------------------
// Memory-model-generic 4-level walker (production `map_4k`, `unmap_4k`,
// `translate`; Kani harnesses supply bounded model memories).
// ---------------------------------------------------------------------------

/// Page-table frame access. `read`/`write` are only called on `root` or on a
/// table address taken from a present, non-huge entry, or returned by `alloc_table`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait TableMemory {
    #[cfg(verus_keep_ghost)]
    verus! {
    /// Content of entry `i` of table frame `t`.
    uninterp spec fn entry(&self, t: u64, i: usize) -> u64;
    /// `t` is a page-table frame owned by this memory (linked or just allocated).
    uninterp spec fn allocated(&self, t: u64) -> bool;
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.allocated(table), index < 512,
        ensures r == self.entry(table, index)))]
    fn read(&self, table: u64, index: usize) -> u64;

    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).allocated(table), index < 512,
        ensures
            final(self).entry(table, index) == entry,
            forall|t: u64, i: usize| !(t == table && i == index)
                ==> #[trigger] final(self).entry(t, i) == old(self).entry(t, i),
            forall|t: u64| #[trigger] final(self).allocated(t) == old(self).allocated(t)))]
    fn write(&mut self, table: u64, index: usize, entry: u64);

    /// A fresh, exclusively owned, zero-filled table frame.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            match r {
                Some(t) => !old(self).allocated(t) && final(self).allocated(t)
                    && t != 0 && t & ADDR == t
                    && (forall|i: usize| #[trigger] final(self).entry(t, i) == 0)
                    && (forall|t2: u64, i: usize| t2 != t ==> #[trigger] final(self).entry(t2, i) == old(self).entry(t2, i))
                    && (forall|t2: u64| t2 != t ==> #[trigger] final(self).allocated(t2) == old(self).allocated(t2)),
                None => (forall|t2: u64, i: usize| #[trigger] final(self).entry(t2, i) == old(self).entry(t2, i))
                    && (forall|t2: u64| #[trigger] final(self).allocated(t2) == old(self).allocated(t2)),
            }))]
    fn alloc_table(&mut self) -> Option<u64>;
}

#[cfg(verus_keep_ghost)]
verus! {

/// Outcome of one `next_or_alloc` on cell `(table, index)`, from `o` to `f`.
pub(crate) open spec fn descend_effect<M: TableMemory>(o: M, f: M, table: u64, index: usize, user_bit: u64, r: Result<u64, &'static str>) -> bool {
    let e = o.entry(table, index);
    &&& forall|t: u64| #[trigger] o.allocated(t) ==> f.allocated(t)
    &&& forall|t: u64, i: usize| o.allocated(t) && !(t == table && i == index)
            ==> #[trigger] f.entry(t, i) == o.entry(t, i)
    &&& match r {
        Ok(n) => {
            ||| (next_table(e) == Some(n) && f.entry(table, index) == e | user_bit
                    && (forall|t: u64| #[trigger] f.allocated(t) == o.allocated(t)))
            ||| (e & FLAG_PRESENT == 0 && !o.allocated(n) && f.allocated(n) && n & ADDR == n && n != 0
                    && f.entry(table, index) == n | FLAG_PRESENT | FLAG_WRITABLE | user_bit
                    && (forall|i: usize| #[trigger] f.entry(n, i) == 0)
                    && (forall|t: u64| t != n ==> #[trigger] f.allocated(t) == o.allocated(t))
                    && (forall|t: u64, i: usize| !o.allocated(t) && t != n ==> #[trigger] f.entry(t, i) == o.entry(t, i)))
        },
        Err(_) => (forall|t: u64, i: usize| #[trigger] f.entry(t, i) == o.entry(t, i))
            && (forall|t: u64| #[trigger] f.allocated(t) == o.allocated(t))
            && next_table(e) is None,
    }
}

} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires old(m).allocated(table), index < 512, user_bit == 0 || user_bit == FLAG_USER,
    ensures descend_effect(*old(m), *final(m), table, index, user_bit, r)))]
pub(crate) fn next_or_alloc<M: TableMemory>(
    m: &mut M,
    table: u64,
    index: usize,
    user_bit: u64,
) -> Result<u64, &'static str> {
    let entry = m.read(table, index);
    if entry & FLAG_PRESENT != 0 {
        if entry & FLAG_HUGE != 0 {
            return Err("cannot descend into huge page");
        }
        // Promote USER on the ancestor if a user leaf is being installed.
        if entry & user_bit != user_bit {
            m.write(table, index, entry | user_bit);
        } else {
            #[cfg(verus_keep_ghost)]
            proof! { assert(entry & user_bit == user_bit ==> entry | user_bit == entry) by (bit_vector); }
        }
        return Ok(entry & ADDR);
    }
    let fresh = match m.alloc_table() {
        Some(t) => t,
        None => return Err("OOM allocating page table"),
    };
    m.write(
        table,
        index,
        fresh | FLAG_PRESENT | FLAG_WRITABLE | user_bit,
    );
    Ok(fresh)
}

#[cfg(verus_keep_ghost)]
verus! {

/// Upper-level cells the update rewrote (owned before) only gained `user_bit`
/// on an existing link or became a fresh link carrying P|W|`user_bit`.
pub(crate) open spec fn upper_bits<M: TableMemory>(o: M, f: M, root: u64, va: u64, user_bit: u64) -> bool {
    forall|k: int| 0 <= k <= 2 && #[trigger] tbl(f, root, va, k) is Some
        && o.allocated(tbl(f, root, va, k).unwrap())
        && f.entry(tbl(f, root, va, k).unwrap(), sidx(va, k)) != o.entry(tbl(f, root, va, k).unwrap(), sidx(va, k))
    ==> {
        let t = tbl(f, root, va, k).unwrap();
        let e = o.entry(t, sidx(va, k));
        ||| (next_table(e) is Some && f.entry(t, sidx(va, k)) == e | user_bit)
        ||| (e & FLAG_PRESENT == 0 && tbl(f, root, va, k + 1) is Some
                && f.entry(t, sidx(va, k)) == tbl(f, root, va, k + 1).unwrap() | FLAG_PRESENT | FLAG_WRITABLE | user_bit)
    }
}

/// Two memories with the same contents have the same walks.
pub(crate) proof fn lemma_tbl_ext<M: TableMemory>(a: M, b: M, root: u64, va: u64, k: int)
    requires forall|t: u64, i: usize| #[trigger] a.entry(t, i) == b.entry(t, i),
    ensures tbl(a, root, va, k) == tbl(b, root, va, k),
    decreases k,
{
    if k > 0 { lemma_tbl_ext(a, b, root, va, k - 1); }
}

pub(crate) proof fn lemma_next_link(e: u64, ub: u64, n: u64)
    ensures
        (ub == 0 || ub == FLAG_USER) && next_table(e) is Some ==> next_table(e | ub) == next_table(e),
        (ub == 0 || ub == FLAG_USER) && n & ADDR == n ==> next_table(n | FLAG_PRESENT | FLAG_WRITABLE | ub) == Some(n),
        next_table(0) is None,
{
    lemma_consts();
    assert((e & 1 != 0 && e & 0x80 == 0) && (ub == 0 || ub == 4) ==> ((e | ub) & 1 != 0 && (e | ub) & 0x80 == 0
        && (e | ub) & 0x000f_ffff_ffff_f000u64 == e & 0x000f_ffff_ffff_f000u64)) by (bit_vector);
    assert(n & 0x000f_ffff_ffff_f000u64 == n && (ub == 0 || ub == 4) ==> ((n | 1u64 | 2u64 | ub) & 1 != 0
        && (n | 1u64 | 2u64 | ub) & 0x80 == 0 && (n | 1u64 | 2u64 | ub) & 0x000f_ffff_ffff_f000u64 == n)) by (bit_vector);
    assert((0u64 & 1) == 0) by (bit_vector);
}

/// Walk facts after the level-`k` cell `(t, sidx(va, k))` was relinked to `n`.
pub(crate) open spec fn relinked<M: TableMemory>(mk: M, mk1: M, root: u64, va: u64, k: int, n: u64, fresh: bool) -> bool {
    &&& forall|j: int| 0 <= j <= k ==> #[trigger] tbl(mk1, root, va, j) == tbl(mk, root, va, j)
    &&& tbl(mk1, root, va, k + 1) == Some(n)
    &&& !fresh ==> forall|j: int| 0 <= j <= 3 ==> #[trigger] tbl(mk1, root, va, j) == tbl(mk, root, va, j)
    &&& fresh ==> tbl(mk, root, va, k + 1) is None
        && (forall|j: int| k + 1 < j <= 3 ==> #[trigger] tbl(mk1, root, va, j) is None)
}

pub(crate) proof fn lemma_tbl_none_up<M: TableMemory>(m: M, root: u64, va: u64, j: int, j2: int)
    requires 0 <= j <= j2, tbl(m, root, va, j) is None,
    ensures tbl(m, root, va, j2) is None,
    decreases j2 - j,
{
    if j2 > j { lemma_tbl_none_up(m, root, va, j, j2 - 1); }
}

pub(crate) proof fn lemma_descend_walk<M: TableMemory>(
    m0: M, mk: M, mk1: M, root: u64, va: u64, k: int, t: u64, ub: u64, n: u64,
)
    requires
        0 <= k <= 2, ub == 0 || ub == FLAG_USER,
        path_effect(m0, mk, root, va, k - 1),
        tbl(mk, root, va, k) == Some(t), mk.allocated(t),
        descend_effect(mk, mk1, t, sidx(va, k), ub, Ok(n)),
    ensures ({
        let fresh = !(next_table(mk.entry(t, sidx(va, k))) == Some(n) && mk1.entry(t, sidx(va, k)) == mk.entry(t, sidx(va, k)) | ub);
        relinked(mk, mk1, root, va, k, n, fresh)
        && (fresh ==> !mk.allocated(n) && mk1.allocated(n) && (forall|i: usize| #[trigger] mk1.entry(n, i) == 0))
    }),
{
    let s = sidx(va, k);
    let e = mk.entry(t, s);
    lemma_next_link(e, ub, n);
    let fresh = !(next_table(e) == Some(n) && mk1.entry(t, s) == e | ub);
    assert forall|j: int| 0 <= j <= 3 && j != k && #[trigger] tbl(mk, root, va, j) is Some
        implies mk1.entry(tbl(mk, root, va, j).unwrap(), sidx(va, j)) == mk.entry(tbl(mk, root, va, j).unwrap(), sidx(va, j)) by {
        assert(tbl(mk, root, va, j) != tbl(mk, root, va, k));
        assert(mk.allocated(tbl(mk, root, va, j).unwrap()) || mk1.allocated(tbl(mk, root, va, j).unwrap()));
    }
    lemma_walk_link(mk, mk1, root, va, 0, k, t, s);
    lemma_walk_link(mk, mk1, root, va, 1, k, t, s);
    lemma_walk_link(mk, mk1, root, va, 2, k, t, s);
    lemma_walk_link(mk, mk1, root, va, 3, k, t, s);
    if fresh {
        assert(next_table(0u64) is None);
        assert(tbl(mk1, root, va, k + 2) is None);
        assert forall|j: int| k + 1 < j <= 3 implies #[trigger] tbl(mk1, root, va, j) is None by {
            lemma_tbl_none_up(mk1, root, va, k + 2, j);
        }
    }
}

/// One `next_or_alloc` at level `k` of the walk of `va` extends the path
/// update by one level.
pub(crate) proof fn lemma_descend<M: TableMemory>(
    m0: M, mk: M, mk1: M, root: u64, va: u64, k: int, t: u64, ub: u64, r: Result<u64, &'static str>,
)
    requires
        0 <= k <= 2, ub == 0 || ub == FLAG_USER,
        path_effect(m0, mk, root, va, k - 1), upper_bits(m0, mk, root, va, ub),
        tbl(mk, root, va, k) == Some(t), mk.allocated(t),
        descend_effect(mk, mk1, t, sidx(va, k), ub, r),
    ensures
        r is Ok ==> path_effect(m0, mk1, root, va, k) && upper_bits(m0, mk1, root, va, ub)
            && tbl(mk1, root, va, k + 1) == Some(r->Ok_0) && mk1.allocated(r->Ok_0),
        r is Err ==> path_effect(m0, mk1, root, va, k - 1) && upper_bits(m0, mk1, root, va, ub),
{
    match r {
        Err(_) => lemma_descend_err(m0, mk, mk1, root, va, k, ub),
        Ok(n) => {
            lemma_descend_walk(m0, mk, mk1, root, va, k, t, ub, n);
            lemma_descend_pe(m0, mk, mk1, root, va, k, t, ub, n);
            lemma_descend_ub(m0, mk, mk1, root, va, k, t, ub, n);
        },
    }
}

#[verifier::spinoff_prover]
pub(crate) proof fn lemma_descend_err<M: TableMemory>(m0: M, mk: M, mk1: M, root: u64, va: u64, k: int, ub: u64)
    requires
        0 <= k <= 2,
        path_effect(m0, mk, root, va, k - 1), upper_bits(m0, mk, root, va, ub),
        forall|t: u64, i: usize| #[trigger] mk1.entry(t, i) == mk.entry(t, i),
        forall|t: u64| #[trigger] mk1.allocated(t) == mk.allocated(t),
    ensures path_effect(m0, mk1, root, va, k - 1), upper_bits(m0, mk1, root, va, ub),
{
    lemma_tbl_ext(mk1, mk, root, va, 0);
    lemma_tbl_ext(mk1, mk, root, va, 1);
    lemma_tbl_ext(mk1, mk, root, va, 2);
    lemma_tbl_ext(mk1, mk, root, va, 3);
    assert forall|t2: u64, i: usize| #[trigger] mk1.entry(t2, i) != m0.entry(t2, i) && m0.allocated(t2)
        implies path_cell(mk1, root, va, t2, i, k - 1) by {
        let j = choose|j: int| 0 <= j <= k - 1 && #[trigger] tbl(mk, root, va, j) == Some(t2) && i == sidx(va, j);
        assert(tbl(mk1, root, va, j) == Some(t2));
    }
    assert forall|t2: u64, i: usize| !m0.allocated(t2) && mk1.allocated(t2) && #[trigger] mk1.entry(t2, i) != 0
        implies path_cell(mk1, root, va, t2, i, k - 1) by {
        let j = choose|j: int| 0 <= j <= k - 1 && #[trigger] tbl(mk, root, va, j) == Some(t2) && i == sidx(va, j);
        assert(tbl(mk1, root, va, j) == Some(t2));
    }
}

#[verifier::spinoff_prover]
pub(crate) proof fn lemma_descend_pe<M: TableMemory>(
    m0: M, mk: M, mk1: M, root: u64, va: u64, k: int, t: u64, ub: u64, n: u64,
)
    requires
        0 <= k <= 2,
        path_effect(m0, mk, root, va, k - 1),
        tbl(mk, root, va, k) == Some(t), mk.allocated(t),
        descend_effect(mk, mk1, t, sidx(va, k), ub, Ok(n)),
        ({
            let fresh = !(next_table(mk.entry(t, sidx(va, k))) == Some(n) && mk1.entry(t, sidx(va, k)) == mk.entry(t, sidx(va, k)) | ub);
            relinked(mk, mk1, root, va, k, n, fresh)
            && (fresh ==> !mk.allocated(n) && mk1.allocated(n) && (forall|i: usize| #[trigger] mk1.entry(n, i) == 0))
        }),
    ensures path_effect(m0, mk1, root, va, k), mk1.allocated(n),
{
    let s = sidx(va, k);
    let fresh = !(next_table(mk.entry(t, s)) == Some(n) && mk1.entry(t, s) == mk.entry(t, s) | ub);
    assert(tbl(mk, root, va, k + 1) is Some ==> mk.allocated(tbl(mk, root, va, k + 1).unwrap()));
    if fresh {
        assert(!m0.allocated(n));
        lemma_none_stays_none(m0, mk, root, va, k - 1, k + 1);
        assert forall|j: int| 0 <= j <= 3 && #[trigger] tbl(m0, root, va, j) is Some implies j <= k by {
            if j > k { lemma_tbl_none_up(m0, root, va, k + 1, j); }
        }
        assert forall|j: int| 0 <= j <= k && #[trigger] tbl(mk, root, va, j) is Some
            implies tbl(mk, root, va, j) != Some(n) by {}
    }
    assert forall|t2: u64, i: usize| #[trigger] mk1.entry(t2, i) != m0.entry(t2, i) && m0.allocated(t2)
        implies path_cell(mk1, root, va, t2, i, k) by {
        if t2 == t && i == s {
            assert(tbl(mk1, root, va, k) == Some(t2));
        } else {
            let j = choose|j: int| 0 <= j <= k - 1 && #[trigger] tbl(mk, root, va, j) == Some(t2) && i == sidx(va, j);
            assert(tbl(mk1, root, va, j) == Some(t2));
        }
    }
    assert forall|t2: u64, i: usize| !m0.allocated(t2) && mk1.allocated(t2) && #[trigger] mk1.entry(t2, i) != 0
        implies path_cell(mk1, root, va, t2, i, k) by {
        if t2 == t && i == s {
            assert(tbl(mk1, root, va, k) == Some(t2));
        } else if fresh && t2 == n {
        } else {
            let j = choose|j: int| 0 <= j <= k - 1 && #[trigger] tbl(mk, root, va, j) == Some(t2) && i == sidx(va, j);
            assert(tbl(mk1, root, va, j) == Some(t2));
        }
    }
}

#[verifier::spinoff_prover]
pub(crate) proof fn lemma_descend_ub<M: TableMemory>(
    m0: M, mk: M, mk1: M, root: u64, va: u64, k: int, t: u64, ub: u64, n: u64,
)
    requires
        0 <= k <= 2,
        path_effect(m0, mk, root, va, k - 1), upper_bits(m0, mk, root, va, ub),
        tbl(mk, root, va, k) == Some(t), mk.allocated(t),
        descend_effect(mk, mk1, t, sidx(va, k), ub, Ok(n)),
        ({
            let fresh = !(next_table(mk.entry(t, sidx(va, k))) == Some(n) && mk1.entry(t, sidx(va, k)) == mk.entry(t, sidx(va, k)) | ub);
            relinked(mk, mk1, root, va, k, n, fresh)
            && (fresh ==> !mk.allocated(n) && mk1.allocated(n) && (forall|i: usize| #[trigger] mk1.entry(n, i) == 0))
        }),
    ensures upper_bits(m0, mk1, root, va, ub),
{
    let s = sidx(va, k);
    assert(mk.entry(t, s) == m0.entry(t, s) || !m0.allocated(t)) by {
        if m0.allocated(t) && mk.entry(t, s) != m0.entry(t, s) {
            let j = choose|j: int| 0 <= j <= k - 1 && #[trigger] tbl(mk, root, va, j) == Some(t) && s == sidx(va, j);
            assert(tbl(mk, root, va, j) == tbl(mk, root, va, k));
        }
    }
    assert forall|k2: int| 0 <= k2 <= 2 && #[trigger] tbl(mk1, root, va, k2) is Some
        && m0.allocated(tbl(mk1, root, va, k2).unwrap())
        && mk1.entry(tbl(mk1, root, va, k2).unwrap(), sidx(va, k2)) != m0.entry(tbl(mk1, root, va, k2).unwrap(), sidx(va, k2))
    implies ({
        let t3 = tbl(mk1, root, va, k2).unwrap();
        let e3 = m0.entry(t3, sidx(va, k2));
        ||| (next_table(e3) is Some && mk1.entry(t3, sidx(va, k2)) == e3 | ub)
        ||| (e3 & FLAG_PRESENT == 0 && tbl(mk1, root, va, k2 + 1) is Some
                && mk1.entry(t3, sidx(va, k2)) == tbl(mk1, root, va, k2 + 1).unwrap() | FLAG_PRESENT | FLAG_WRITABLE | ub)
    }) by {
        if k2 != k {
            assert(tbl(mk, root, va, k2) == tbl(mk1, root, va, k2));
            assert(tbl(mk, root, va, k2) != tbl(mk, root, va, k));
            assert(mk.allocated(tbl(mk, root, va, k2).unwrap()));
            assert(tbl(mk, root, va, k2 + 1) == tbl(mk1, root, va, k2 + 1));
        }
    }
}

/// One cell change at the level-`k` cell `(t, s)` of the walk, which keeps
/// other walk cells: levels up to `k` are unchanged and `k+1` follows the cell.
pub(crate) proof fn lemma_walk_link<M: TableMemory>(a: M, b: M, root: u64, va: u64, j: int, k: int, t: u64, s: usize)
    requires
        0 <= j <= 3, 0 <= k <= 2, tbl(a, root, va, k) == Some(t), s == sidx(va, k),
        forall|j2: int| 0 <= j2 <= 3 && j2 != k && #[trigger] tbl(a, root, va, j2) is Some
            ==> b.entry(tbl(a, root, va, j2).unwrap(), sidx(va, j2)) == a.entry(tbl(a, root, va, j2).unwrap(), sidx(va, j2)),
    ensures
        j <= k ==> tbl(b, root, va, j) == tbl(a, root, va, j),
        j > k + 1 && next_table(b.entry(t, s)) == next_table(a.entry(t, s)) ==> tbl(b, root, va, j) == tbl(a, root, va, j),
        j == k + 1 ==> tbl(b, root, va, j) == next_table(b.entry(t, s)),
    decreases j,
{
    if j > 0 { lemma_walk_link(a, b, root, va, j - 1, k, t, s); }
}

/// Writing the leaf cell at the end of the walk completes the update.
pub(crate) proof fn lemma_leaf_write<M: TableMemory>(
    m0: M, m3: M, m4: M, root: u64, va: u64, t: u64, leaf: u64, ub: u64,
)
    requires
        wf(m0, root),
        path_effect(m0, m3, root, va, 2), upper_bits(m0, m3, root, va, ub),
        tbl(m3, root, va, 3) == Some(t), m3.allocated(t),
        m4.entry(t, sidx(va, 3)) == leaf,
        forall|t2: u64, i: usize| !(t2 == t && i == sidx(va, 3)) ==> #[trigger] m4.entry(t2, i) == m3.entry(t2, i),
        forall|t2: u64| #[trigger] m4.allocated(t2) == m3.allocated(t2),
    ensures
        path_effect(m0, m4, root, va, 3), upper_bits(m0, m4, root, va, ub),
        pe(m4, root, va, 3) == Some(leaf), tbl(m4, root, va, 3) == Some(t),
{
    // The leaf cell is read at level 3 only; the walk's tables are distinct,
    // so every upper cell of the walk is unchanged.
    assert forall|j: int| 0 <= j <= 3 implies #[trigger] tbl(m4, root, va, j) == tbl(m3, root, va, j) by {
        lemma_walk_same_upto(m3, m4, root, va, j, t, sidx(va, 3));
    }
    assert forall|t2: u64, i: usize| #[trigger] m4.entry(t2, i) != m0.entry(t2, i) && m0.allocated(t2)
        implies path_cell(m4, root, va, t2, i, 3) by {
        if t2 == t && i == sidx(va, 3) {
            assert(tbl(m4, root, va, 3) == Some(t2));
        } else {
            assert(m3.entry(t2, i) != m0.entry(t2, i));
            let k = choose|k: int| 0 <= k <= 2 && #[trigger] tbl(m3, root, va, k) == Some(t2) && i == sidx(va, k);
            assert(tbl(m4, root, va, k) == Some(t2));
        }
    }
    assert forall|t2: u64, i: usize| !m0.allocated(t2) && m4.allocated(t2) && #[trigger] m4.entry(t2, i) != 0
        implies path_cell(m4, root, va, t2, i, 3) by {
        if t2 == t && i == sidx(va, 3) {
            assert(tbl(m4, root, va, 3) == Some(t2));
        } else {
            assert(m3.entry(t2, i) != 0);
            let k = choose|k: int| 0 <= k <= 2 && #[trigger] tbl(m3, root, va, k) == Some(t2) && i == sidx(va, k);
            assert(tbl(m4, root, va, k) == Some(t2));
        }
    }
    assert forall|k: int| 0 <= k <= 2 && #[trigger] tbl(m4, root, va, k) is Some
        implies !(tbl(m4, root, va, k).unwrap() == t && sidx(va, k) == sidx(va, 3)) by {
        assert(tbl(m3, root, va, k) == tbl(m4, root, va, k));
        if tbl(m4, root, va, k).unwrap() == t {
            assert(tbl(m3, root, va, k) == tbl(m3, root, va, 3));
        }
    }
    assert(upper_bits(m0, m4, root, va, ub)) by {
        assert forall|k: int| 0 <= k <= 2 && #[trigger] tbl(m4, root, va, k) is Some
            implies m4.entry(tbl(m4, root, va, k).unwrap(), sidx(va, k)) == m3.entry(tbl(m4, root, va, k).unwrap(), sidx(va, k))
                && tbl(m4, root, va, k + 1) == tbl(m3, root, va, k + 1) by {
            assert(!(tbl(m4, root, va, k).unwrap() == t && sidx(va, k) == sidx(va, 3)));
            assert(tbl(m4, root, va, k + 1) == tbl(m3, root, va, k + 1));
        }
    }
}

/// The walk of `va` to level `j` is unchanged when only cell `(t, i)` of the
/// walk's level-3 table changed (`t` is not an upper table of the walk).
pub(crate) proof fn lemma_walk_same_upto<M: TableMemory>(a: M, b: M, root: u64, va: u64, j: int, t: u64, i: usize)
    requires
        0 <= j <= 3,
        forall|t2: u64, i2: usize| !(t2 == t && i2 == i) ==> #[trigger] b.entry(t2, i2) == a.entry(t2, i2),
        tbl(a, root, va, 3) == Some(t),
        forall|k1: int, k2: int| 0 <= k1 <= 3 && 0 <= k2 <= 3 && #[trigger] tbl(a, root, va, k1) is Some
            && tbl(a, root, va, k1) == #[trigger] tbl(a, root, va, k2) ==> k1 == k2,
    ensures tbl(b, root, va, j) == tbl(a, root, va, j),
    decreases j,
{
    if j > 0 {
        lemma_walk_same_upto(a, b, root, va, j - 1, t, i);
        if let Some(t2) = tbl(a, root, va, j - 1) {
            if t2 == t {
                assert(tbl(a, root, va, j - 1) == tbl(a, root, va, 3));
            }
        }
    }
}

} // verus!

#[cfg(verus_keep_ghost)]
verus! {
/// The physical frame and U/S decision checked before publication must
/// survive software metadata and the final walk. No ownership assumption.
pub(crate) open spec fn claim_matches(entry: Option<u64>, frame: u64, flags: u64) -> bool {
    match entry {
        Some(e) => e & 0x000f_ffff_ffff_f000u64 == frame && e & 4 == flags & 4,
        None => false,
    }
}
} // verus!

/// Admit and install a 4 KiB leaf under `root`. Replaces an existing 4K leaf.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(*old(m), root),
    ensures
        path_effect(*old(m), *final(m), root, vaddr, if r is Ok { 3int } else { 2int }),
        upper_bits(*old(m), *final(m), root, vaddr, flags.0 & FLAG_USER),
        r is Ok ==> claim_matches(pe(*final(m), root, vaddr, 3), frame, flags.0),
        r is Ok ==> pe(*final(m), root, vaddr, 3) == Some(leaf_spec(frame, flags.0)),
        r is Ok ==> leaf_ok(leaf_spec(frame, flags.0), vaddr),
        r is Ok ==> r->Ok_0 == match view(*old(m), root, vaddr) { Some(e) => e, None => 0u64 },
        flags.0 & FLAG_USER != 0 && !user_range_spec(vaddr, 4096)
            ==> forall|t: u64, i: usize| #[trigger] final(m).entry(t, i) == old(m).entry(t, i),
))]
pub(crate) fn map_4k_in<M: TableMemory>(
    m: &mut M,
    root: u64,
    vaddr: u64,
    frame: u64,
    flags: PageFlags,
) -> Result<u64, &'static str> {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_consts(); assert(0u64 | 0u64 == 0u64) by (bit_vector); assert(forall|x: u64| x | 0u64 == x) by (bit_vector); }
    map_4k_soft_in(m, root, vaddr, frame, flags, 0)
}

/// `map_4k_in` plus software-only leaf bits (`FLAG_SHARED`, CoW). Returns the
/// replaced leaf entry (0 if the slot was empty) so the caller can release it.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(*old(m), root),
    ensures
        path_effect(*old(m), *final(m), root, vaddr, if r is Ok { 3int } else { 2int }),
        upper_bits(*old(m), *final(m), root, vaddr, flags.0 & FLAG_USER),
        r is Ok ==> claim_matches(pe(*final(m), root, vaddr, 3), frame, flags.0),
        r is Ok ==> pe(*final(m), root, vaddr, 3) == Some(leaf_spec(frame, flags.0) | soft),
        r is Ok ==> leaf_ok(leaf_spec(frame, flags.0) | soft, vaddr),
        r is Ok ==> soft & !(FLAG_SHARED | COW_SOFT) == 0,
        r is Ok ==> r->Ok_0 == match view(*old(m), root, vaddr) { Some(e) => e, None => 0u64 },
        flags.0 & FLAG_USER != 0 && !user_range_spec(vaddr, 4096)
            ==> forall|t: u64, i: usize| #[trigger] final(m).entry(t, i) == old(m).entry(t, i),
))]
pub(crate) fn map_4k_soft_in<M: TableMemory>(
    m: &mut M,
    root: u64,
    vaddr: u64,
    frame: u64,
    flags: PageFlags,
    soft: u64,
) -> Result<u64, &'static str> {
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost m0 = *m; lemma_consts(); }
    if !soft_bits_admitted(soft, flags.0) || flags.0 & (FLAG_SHARED | COW_SOFT) != 0 {
        return Err("unsupported software leaf bits");
    }
    let leaf = match checked_leaf_4k(vaddr, frame, flags) {
        Ok(l) => l | soft,
        Err(e) => return Err(e),
    };
    #[cfg(verus_keep_ghost)]
    proof! {
        let l = leaf_spec(frame, flags.0);
        let va = vaddr;
        let f = flags.0;
        assert((l | soft) & 0x000f_ffff_ffff_f000u64 == frame && (l | soft) & 4 == f & 4) by (bit_vector)
            requires l & 0x000f_ffff_ffff_f000u64 == frame,
                l == frame | f || l == frame | f | 1u64,
                soft & !((1u64 << 9) | (1u64 << 11) | (1u64 << 52) | (0x3fu64 << 53)) == 0;
        assert(claim_matches(Some(leaf), frame, f));
        // Soft bits never add W, U or P, nor remove NX: leaf_ok survives.
        assert(soft & !((1u64 << 9) | (1u64 << 11) | (1u64 << 52) | (0x3fu64 << 53)) == 0 ==> (
            ((l | soft) & 2 != 0) == (l & 2 != 0) && ((l | soft) & 4 != 0) == (l & 4 != 0)
            && ((l | soft) & (1u64 << 63) != 0) == (l & (1u64 << 63) != 0)
            && ((l | soft) & (1u64 | (1u64 << 10)) != 0) == (l & (1u64 | (1u64 << 10)) != 0))) by (bit_vector);
        assert(leaf_ok(l | soft, va));
        assert(live(l | soft));
    }
    let user_bit = flags.0 & FLAG_USER;
    #[cfg(verus_keep_ghost)]
    proof! {
        let f = flags.0;
        assert(f & 4 == 0 || f & 4 == 4) by (bit_vector);
        lemma_sidx_bound(vaddr, 0);
        assert(path_effect(m0, m0, root, vaddr, -1));
        assert(upper_bits(m0, m0, root, vaddr, user_bit));
    }
    let r3 = next_or_alloc(m, root, p4_index(vaddr), user_bit);
    #[cfg(verus_keep_ghost)]
    proof! { lemma_descend(m0, m0, *m, root, vaddr, 0, root, user_bit, r3); }
    let p3 = match r3 {
        Ok(t) => t,
        Err(e) => return Err(e),
    };
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost m1 = *m; }
    let r2 = next_or_alloc(m, p3, p3_index(vaddr), user_bit);
    #[cfg(verus_keep_ghost)]
    proof! { lemma_descend(m0, m1, *m, root, vaddr, 1, p3, user_bit, r2); }
    let p2 = match r2 {
        Ok(t) => t,
        Err(e) => return Err(e),
    };
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost m2 = *m; }
    let r1 = next_or_alloc(m, p2, p2_index(vaddr), user_bit);
    #[cfg(verus_keep_ghost)]
    proof! { lemma_descend(m0, m2, *m, root, vaddr, 2, p2, user_bit, r1); }
    let p1 = match r1 {
        Ok(t) => t,
        Err(e) => return Err(e),
    };
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost m3 = *m; }
    let old = m.read(p1, p1_index(vaddr));
    m.write(p1, p1_index(vaddr), leaf);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_leaf_write(m0, m3, *m, root, vaddr, p1, leaf, user_bit);
        // The replaced entry is the old view: the old walk, if it reached
        // level 3, is the new one; a fresh table holds zero there.
        if tbl(m0, root, vaddr, 3) is Some {
            assert(tbl(m3, root, vaddr, 3) == tbl(m0, root, vaddr, 3));
            assert(m3.entry(p1, sidx(vaddr, 3)) == m0.entry(p1, sidx(vaddr, 3)));
        } else {
            assert(!m0.allocated(p1));
            assert(m3.entry(p1, sidx(vaddr, 3)) == 0);
            assert(!live(0u64)) by (bit_vector);
        }
    }
    Ok(if leaf_live(old) { old } else { 0 })
}

#[cfg(verus_keep_ghost)]
verus! {

pub(crate) open spec fn leaf_va(va: u64) -> bool {
    (va <= 0x0000_7fff_ffff_ffffu64 || va >= 0xffff_8000_0000_0000u64) && va & 4095 == 0
}

/// A well-formed walk visits distinct tables.
pub(crate) proof fn lemma_wf_distinct<M: TableMemory>(m: M, root: u64, va: u64)
    requires wf(m, root),
    ensures forall|k1: int, k2: int| 0 <= k1 <= 3 && 0 <= k2 <= 3 && #[trigger] tbl(m, root, va, k1) is Some
        && tbl(m, root, va, k1) == #[trigger] tbl(m, root, va, k2) ==> k1 == k2,
{
}

/// A cell of an owned table that root `b` reads is unchanged by a path update
/// of `va` under `a` when `b` shares no table with that walk.
pub(crate) proof fn lemma_cross_cell<M: TableMemory>(o: M, f: M, a: u64, va: u64, kmax: int, b: u64, v: u64, k: int)
    requires
        path_effect(o, f, a, va, kmax), off_path(o, a, va, b), 0 <= k <= 3, 0 <= kmax <= 3,
        tbl(o, b, v, k) is Some, o.allocated(tbl(o, b, v, k).unwrap()),
    ensures f.entry(tbl(o, b, v, k).unwrap(), sidx(v, k)) == o.entry(tbl(o, b, v, k).unwrap(), sidx(v, k)),
{
    let t = tbl(o, b, v, k).unwrap();
    if f.entry(t, sidx(v, k)) != o.entry(t, sidx(v, k)) {
        let kk = choose|kk: int| 0 <= kk <= kmax && #[trigger] tbl(f, a, va, kk) == Some(t) && sidx(v, k) == sidx(va, kk);
        assert(tbl(o, a, va, kk) == Some(t));
        assert(tbl(o, b, v, k) != tbl(o, a, va, kk));
    }
}

/// Walks under `b` are unchanged (levels 0..=k).
pub(crate) proof fn lemma_cross_walk<M: TableMemory>(o: M, f: M, a: u64, va: u64, kmax: int, b: u64, v: u64, k: int)
    requires
        wf(o, b), path_effect(o, f, a, va, kmax), off_path(o, a, va, b), 0 <= k <= 3, 0 <= kmax <= 3,
    ensures tbl(f, b, v, k) == tbl(o, b, v, k),
    decreases k,
{
    if k > 0 {
        lemma_cross_walk(o, f, a, va, kmax, b, v, k - 1);
        if tbl(o, b, v, k - 1) is Some {
            lemma_cross_cell(o, f, a, va, kmax, b, v, k - 1);
        }
    }
}

/// Cross-root non-interference: a map/unmap under `a` leaves every entry the
/// MMU reads under any root `b` that shares no table with the updated walk
/// unchanged, so `b`'s translations (and leaves) are exactly preserved.
pub(crate) proof fn lemma_cross_root<M: TableMemory>(o: M, f: M, a: u64, va: u64, kmax: int, b: u64)
    requires
        wf(o, b), path_effect(o, f, a, va, kmax), off_path(o, a, va, b), 0 <= kmax <= 3,
    ensures
        mmu_view_same(o, f, b),
        forall|v: u64| #[trigger] view(f, b, v) == view(o, b, v),
{
    assert forall|v: u64, k: int| 0 <= k <= 3 implies #[trigger] pe(f, b, v, k) == pe(o, b, v, k) by {
        lemma_cross_walk(o, f, a, va, kmax, b, v, k);
        if tbl(o, b, v, k) is Some { lemma_cross_cell(o, f, a, va, kmax, b, v, k); }
    }
    assert forall|v: u64| #[trigger] view(f, b, v) == view(o, b, v) by {
        lemma_cross_walk(o, f, a, va, kmax, b, v, 3);
        if tbl(o, b, v, 3) is Some { lemma_cross_cell(o, f, a, va, kmax, b, v, 3); }
    }
}

} // verus!

/// The level-1 table of the walk of a canonical, page-aligned `vaddr`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(*m, root),
    ensures
        r == if leaf_va(vaddr) { tbl(*m, root, vaddr, 3) } else { None },
        r is Some ==> m.allocated(r->Some_0),
))]
fn walk_to_l1<M: TableMemory>(m: &M, root: u64, vaddr: u64) -> Option<u64> {
    if !is_canonical_address(vaddr) || vaddr & 4095 != 0 {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! { lemma_sidx_bound(vaddr, 0); lemma_sidx_bound(vaddr, 1); lemma_sidx_bound(vaddr, 2); assert(tbl(*m, root, vaddr, 0) == Some(root)); }
    let e = m.read(root, p4_index(vaddr));
    if e & FLAG_PRESENT == 0 || e & FLAG_HUGE != 0 {
        #[cfg(verus_keep_ghost)]
        proof! { assert(tbl(*m, root, vaddr, 1) is None); lemma_tbl_none_up(*m, root, vaddr, 1, 3); }
        return None;
    }
    let t1 = e & ADDR;
    #[cfg(verus_keep_ghost)]
    proof! { assert(tbl(*m, root, vaddr, 1) == Some(t1)); }
    let e = m.read(t1, p3_index(vaddr));
    if e & FLAG_PRESENT == 0 || e & FLAG_HUGE != 0 {
        #[cfg(verus_keep_ghost)]
        proof! { assert(tbl(*m, root, vaddr, 2) is None); lemma_tbl_none_up(*m, root, vaddr, 2, 3); }
        return None;
    }
    let t2 = e & ADDR;
    #[cfg(verus_keep_ghost)]
    proof! { assert(tbl(*m, root, vaddr, 2) == Some(t2)); }
    let e = m.read(t2, p2_index(vaddr));
    if e & FLAG_PRESENT == 0 || e & FLAG_HUGE != 0 {
        #[cfg(verus_keep_ghost)]
        proof! { assert(tbl(*m, root, vaddr, 3) is None); lemma_tbl_none_up(*m, root, vaddr, 3, 3); }
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! { assert(tbl(*m, root, vaddr, 3) == Some(e & ADDR)); }
    Some(e & ADDR)
}

/// The present 4 KiB leaf entry mapping `vaddr`, if any (no mutation).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(*m, root),
    ensures r == if leaf_va(vaddr) { view(*m, root, vaddr) } else { None },
))]
pub(crate) fn leaf_entry_in<M: TableMemory>(m: &M, root: u64, vaddr: u64) -> Option<u64> {
    let table = match walk_to_l1(m, root, vaddr) {
        Some(t) => t,
        None => return None,
    };
    let e1 = m.read(table, p1_index(vaddr));
    if leaf_live(e1) { Some(e1) } else { None }
}

/// Remove a live 4 KiB leaf and return the whole former entry. Only the
/// leaf cell changes; the walk and every other mapping are untouched.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(*old(m), root),
    ensures
        r == if leaf_va(vaddr) { view(*old(m), root, vaddr) } else { None },
        r is None ==> forall|t: u64, i: usize| #[trigger] final(m).entry(t, i) == old(m).entry(t, i),
        r is Some ==> path_effect(*old(m), *final(m), root, vaddr, 3)
            && pe(*final(m), root, vaddr, 3) == Some(0u64)
            && forall|k: int| 0 <= k <= 3 ==> #[trigger] tbl(*final(m), root, vaddr, k) == tbl(*old(m), root, vaddr, k),
        forall|t: u64| #[trigger] final(m).allocated(t) == old(m).allocated(t),
))]
pub(crate) fn unmap_4k_entry_in<M: TableMemory>(m: &mut M, root: u64, vaddr: u64) -> Option<u64> {
    let table = match walk_to_l1(m, root, vaddr) {
        Some(t) => t,
        None => return None,
    };
    let e1 = m.read(table, p1_index(vaddr));
    if !leaf_live(e1) {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost m0 = *m; }
    m.write(table, p1_index(vaddr), 0);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_wf_distinct(m0, root, vaddr);
        let s = sidx(vaddr, 3);
        assert forall|j: int| 0 <= j <= 3 implies #[trigger] tbl(*m, root, vaddr, j) == tbl(m0, root, vaddr, j) by {
            lemma_walk_same_upto(m0, *m, root, vaddr, j, table, s);
        }
        assert forall|t2: u64, i: usize| #[trigger] m.entry(t2, i) != m0.entry(t2, i) && m0.allocated(t2)
            implies path_cell(*m, root, vaddr, t2, i, 3) by {
            assert(tbl(*m, root, vaddr, 3) == Some(t2));
        }
        assert forall|k: int| 0 <= k <= 3 && #[trigger] tbl(*m, root, vaddr, k) is Some
            implies m0.allocated(tbl(*m, root, vaddr, k).unwrap()) by {}
    }
    Some(e1)
}

/// Per-page usercopy permission decision. `accepts` is the decision as a
/// function of the page: the reader runs under the usercopy pin, so the
/// tables it reads are stable for the whole validation (see `tlb`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) trait PageCheck {
    #[cfg(verus_keep_ghost)]
    verus! { uninterp spec fn accepts(&self, page: u64) -> bool; }

    /// Called only on page-aligned pages wholly inside the user range.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires page & 0xfff == 0, user_range_spec(page, 4096),
        ensures r == old(self).accepts(page),
            forall|p: u64| #[trigger] final(self).accepts(p) == old(self).accepts(p)))]
    fn accessible(&mut self, page: u64) -> bool;
}

#[cfg(verus_keep_ghost)]
verus! {

pub(crate) open spec fn span_first(addr: u64) -> u64 { addr & !0xfffu64 }
pub(crate) open spec fn span_last(addr: u64, len: usize) -> u64 { ((addr + len - 1) as u64) & !0xfffu64 }

/// Every page of the span `[addr, addr + len)` is accepted.
pub(crate) open spec fn span_ok<C: PageCheck>(c: C, addr: u64, len: usize) -> bool {
    forall|p: u64| span_first(addr) <= p <= span_last(addr, len) && p & 0xfff == 0
        ==> #[trigger] c.accepts(p)
}

} // verus!

/// Shared nonempty-span traversal: `Ok` iff the span is a valid user range
/// and every page of it is accepted; pages are checked in order and only
/// user pages are ever passed to the checker.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Ok ==> len > 0 && user_range_spec(addr, len) && span_ok(*old(check), addr, len),
        r is Err ==> r->Err_0 == -14i64,
        len > 0 && user_range_spec(addr, len) && span_ok(*old(check), addr, len) ==> r is Ok,
        forall|p: u64| #[trigger] final(check).accepts(p) == old(check).accepts(p),
))]
pub(crate) fn validate_copy_span<C: PageCheck>(
    addr: u64,
    len: usize,
    check: &mut C,
) -> Result<(), i64> {
    if len == 0 || !is_valid_user_range(addr, len) {
        return Err(-EFAULT);
    }
    let first = addr & !(PAGE_SIZE - 1);
    let last = (addr + len as u64 - 1) & !(PAGE_SIZE - 1);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_consts();
        let l = len as u64;
        assert(0x10000u64 <= addr && addr + l <= 0x7fff_ffff_f000u64 && l > 0 ==> (
            (addr & !0xfffu64) <= ((addr + l - 1) as u64 & !0xfffu64)
            && (addr & !0xfffu64) & 0xfff == 0 && ((addr + l - 1) as u64 & !0xfffu64) & 0xfff == 0
            && (addr & !0xfffu64) >= 0x10000u64
            && ((addr + l - 1) as u64 & !0xfffu64) + 4096 <= 0x7fff_ffff_f000u64)) by (bit_vector);
    }
    let mut page = first;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            first <= page <= last, page & 0xfff == 0, last & 0xfff == 0,
            first == span_first(addr), last == span_last(addr, len),
            first >= USER_MIN, last + 4096 <= USER_MAX,
            len > 0, user_range_spec(addr, len),
            forall|p: u64| #[trigger] check.accepts(p) == old(check).accepts(p),
            forall|p: u64| first <= p < page && p & 0xfff == 0 ==> #[trigger] old(check).accepts(p),
        decreases last - page,
    ))]
    loop {
        #[cfg(verus_keep_ghost)]
        proof! { assert(page + 4096 <= USER_MAX); assert(user_range_spec(page, 4096)); }
        if !check.accessible(page) {
            return Err(-EFAULT);
        }
        if page == last {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert forall|p: u64| span_first(addr) <= p <= span_last(addr, len) && p & 0xfff == 0
                    implies #[trigger] old(check).accepts(p) by { if p == page {} }
            }
            return Ok(());
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(page < last && page & 0xfff == 0 && last & 0xfff == 0 ==> page + 4096 <= last) by (bit_vector);
            assert(page & 0xfff == 0 && page < 0xffff_ffff_ffff_0000u64 ==> (page + 4096) as u64 & 0xfff == 0) by (bit_vector);
            assert(forall|p: u64| page < p < page + 4096 ==> p & 0xfff != 0) by (bit_vector)
                requires page & 0xfff == 0;
        }
        page += PAGE_SIZE;
    }
}

/// The one composition used by both copy directions: empty copies succeed
/// without touching memory, `copy` runs only after the whole span validated,
/// and the copy status (0, or the fixup's -EFAULT) becomes the result.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires len > 0 && user_range_spec(addr, len) && span_ok(*old(check), addr, len) ==> copy.requires(()),
    ensures
        len == 0 ==> r is Ok,
        r is Ok && len > 0 ==> user_range_spec(addr, len) && span_ok(*old(check), addr, len),
))]
pub(crate) fn copy_checked<C: PageCheck, F: FnOnce() -> i64>(
    addr: u64,
    len: usize,
    check: &mut C,
    copy: F,
) -> Result<(), i64> {
    if len == 0 {
        return Ok(());
    }
    match validate_copy_span(addr, len, check) {
        Ok(()) => {}
        Err(e) => return Err(e),
    }
    let status = copy();
    if status == 0 { Ok(()) } else { Err(status) }
}
