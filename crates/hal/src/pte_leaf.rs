//! FormLang page-table entry write/clear boundary (FORM-CODEV G5).
//!
//! Mirrors `FormLang/Sys/X86Pte.lean`. The kernel changes a mapping by
//! storing the entry through the direct map and invalidating the page
//! (`mov [KBASE + a], e; invlpg [va]`). The Lean file proves, on the
//! `X86.Machine` page-table/TLB model:
//!
//! * `pteSet_post`: exact final state: memory at `a` becomes `e`, the TLB
//!   loses exactly the current-PCID and global entries of `vpn va`.
//! * `pteClear_faults`: if the post-state walk for `va` reaches the cleared
//!   slot, every later access of `va` faults.
//! * `pteSet_maps`: if it reaches the written slot and `e` is present, `va`
//!   translates to `e`'s frame.
//! * `noflush_stale`: without `invlpg`, a TLB hit before the store gives the
//!   same translation afterwards, whatever was written (including 0).
//!
//! Here [`Mach`] is that state, abstracted for Rust callers: entry memory
//! keyed by physical address, a PCID-tagged TLB, the current PCID. The
//! hardware walk is the uninterpreted [`walk_slot`]: which level-0 slot the
//! walk of `va` reaches in a given memory (Lean `pre ... = some (b0, ..)`,
//! `a = b0 + idx va 0`). [`pte_set`] / [`pte_set_noflush`] are
//! `external_body`: their `ensures` are `pteSet_post` / `noflush_post`,
//! trusted from the Lean theorems (the emitted-instruction link is G1/G2).
//! The three consequence theorems are re-proved in Verus from those
//! postconditions (`lemma_pte_clear_faults`, `lemma_pte_set_maps`,
//! `lemma_noflush_stale`), so callers reason only through the boundary.
//!
//! Not modelled (vs Lean): W/U/PK permission checks (`allowed`), A/D bits,
//! paging-structure caches, other CPUs (shootdown is G8).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Global-page TLB tag (Lean `GTAG`): never equal to a real PCID (< 4096).
pub open spec fn gtag() -> nat { 4096 }

pub open spec fn vpn(va: u64) -> nat { (va / 4096) as nat }

pub open spec fn present(e: u64) -> bool { e & 1 == 1 }

/// Lean `nextBase`: the 4 KiB frame address in bits 12..51.
pub open spec fn frame_of(e: u64) -> u64 { e & 0x000f_ffff_ffff_f000u64 }

/// Abstract `X86.Machine` state relevant to a PTE store.
pub struct Mach {
    /// Physical address -> entry word.
    pub mem: Map<int, u64>,
    /// (PCID or `gtag()`, vpn) -> cached leaf entry.
    pub tlb: Map<(nat, nat), u64>,
    /// Current PCID (`pcid s`).
    pub pcid: nat,
}

/// The level-0 slot the hardware walk of `va` reaches in `mem`, if any.
pub uninterp spec fn walk_slot(mem: Map<int, u64>, va: u64) -> Option<int>;

pub open spec fn hit(m: Mach, va: u64) -> Option<u64> {
    if m.tlb.dom().contains((m.pcid, vpn(va))) {
        Some(m.tlb[(m.pcid, vpn(va))])
    } else if m.tlb.dom().contains((gtag(), vpn(va))) {
        Some(m.tlb[(gtag(), vpn(va))])
    } else {
        None
    }
}

/// Translation of `va` (Lean `(xlate s va wr).1`, permissions elided).
pub open spec fn xlate(m: Mach, va: u64) -> Option<int> {
    match hit(m, va) {
        Some(e) => Some(frame_of(e) + va % 4096),
        None => match walk_slot(m.mem, va) {
            Some(a) => if m.mem.dom().contains(a) && present(m.mem[a]) {
                Some(frame_of(m.mem[a]) + va % 4096)
            } else {
                None
            },
            None => None,
        },
    }
}

/// Lean `pteSet_post` (registers elided).
pub open spec fn pte_set_post(m: Mach, a: int, va: u64, e: u64) -> Mach {
    Mach {
        mem: m.mem.insert(a, e),
        tlb: m.tlb.remove((m.pcid, vpn(va))).remove((gtag(), vpn(va))),
        pcid: m.pcid,
    }
}

/// Lean `noflush_post`.
pub open spec fn noflush_post(m: Mach, a: int, e: u64) -> Mach {
    Mach { mem: m.mem.insert(a, e), ..m }
}

/// Lean `pteSet_tlb`: exactly the current-PCID and global entries of
/// `vpn va` are dropped.
pub proof fn lemma_pte_set_tlb(m: Mach, a: int, va: u64, e: u64, q: nat, v: nat)
    ensures
        pte_set_post(m, a, va, e).tlb.dom().contains((q, v)) == (
            m.tlb.dom().contains((q, v)) && !((q == m.pcid || q == gtag()) && v == vpn(va))),
        pte_set_post(m, a, va, e).tlb.dom().contains((q, v))
            ==> pte_set_post(m, a, va, e).tlb[(q, v)] == m.tlb[(q, v)],
{
}

/// Lean `pteClear_faults`.
pub proof fn lemma_pte_clear_faults(m: Mach, a: int, va: u64)
    requires walk_slot(m.mem.insert(a, 0), va) == Some(a),
    ensures xlate(pte_set_post(m, a, va, 0), va) is None,
{
    assert(0u64 & 1 == 0) by (bit_vector);
}

/// Lean `pteSet_maps`.
pub proof fn lemma_pte_set_maps(m: Mach, a: int, va: u64, e: u64)
    requires walk_slot(m.mem.insert(a, e), va) == Some(a), present(e),
    ensures xlate(pte_set_post(m, a, va, e), va) == Some(frame_of(e) + va % 4096),
{
}

/// Lean `noflush_stale`.
pub proof fn lemma_noflush_stale(m: Mach, a: int, e: u64, va: u64)
    requires hit(m, va) is Some,
    ensures xlate(noflush_post(m, a, e), va) == xlate(m, va),
{
}

/// Lean `stale_witness`: page 5 cached as frame 0x7000, its entry cleared
/// without `invlpg`, still translates.
pub proof fn stale_witness()
    ensures ({
        let m = Mach { mem: Map::empty(), tlb: Map::empty().insert((0nat, 5nat), 0x7042u64), pcid: 0 };
        xlate(noflush_post(m, 0x9000, 0), 20480u64) == Some(0x7000int)
    }),
{
    let m = Mach { mem: Map::empty(), tlb: Map::empty().insert((0nat, 5nat), 0x7042u64), pcid: 0 };
    assert(vpn(20480u64) == 5);
    assert(hit(noflush_post(m, 0x9000, 0), 20480u64) == Some(0x7042u64));
    assert(0x7042u64 & 0x000f_ffff_ffff_f000u64 == 0x7000u64) by (bit_vector);
}

} // verus!

/// Store entry `e` into the PTE slot `entry` (physical address `a`, ghost)
/// and invalidate `va` on this CPU. Spec = Lean `pteSet_post`.
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    with Ghost(m): Ghost<Mach>, Ghost(a): Ghost<int> -> after: Ghost<Mach>
    ensures
        *final(entry) == e,
        after@ == pte_set_post(m, a, va, e),
))]
#[inline]
pub fn pte_set(entry: &mut u64, va: u64, e: u64) {
    // Order: the store precedes the invalidation (the `asm!` in `invlpg` is
    // a compiler memory barrier), so no walk after `invlpg` can refill the
    // TLB from the old entry.
    *entry = e;
    invlpg(va);
    #[cfg(verus_keep_ghost)]
    proof_with! { |= Ghost(pte_set_post(m, a, va, e)) }
    ()
}

/// The store without the invalidation (caller batches the flush). Spec =
/// Lean `noflush_post`: cached translations of the slot stay live.
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    with Ghost(m): Ghost<Mach>, Ghost(a): Ghost<int> -> after: Ghost<Mach>
    ensures
        *final(entry) == e,
        after@ == noflush_post(m, a, e),
))]
#[inline]
pub fn pte_set_noflush(entry: &mut u64, e: u64) {
    *entry = e;
    #[cfg(verus_keep_ghost)]
    proof_with! { |= Ghost(noflush_post(m, a, e)) }
    ()
}

/// Lean `pteClear`: store 0 and invalidate. Verified caller of [`pte_set`]:
/// if the walk for `va` reaches the cleared slot, `va` no longer translates.
#[cfg_attr(verus_keep_ghost, verus_spec(
    with Ghost(m): Ghost<Mach>, Ghost(a): Ghost<int> -> after: Ghost<Mach>
    requires walk_slot(m.mem.insert(a, 0), va) == Some(a),
    ensures
        *final(entry) == 0,
        after@ == pte_set_post(m, a, va, 0),
        xlate(after@, va) is None,
))]
pub fn pte_clear(entry: &mut u64, va: u64) {
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost mut after_set: Mach; }
    #[cfg(verus_keep_ghost)]
    proof_with! { Ghost(m), Ghost(a) => Ghost(after_set) }
    pte_set(entry, va, 0);
    #[cfg(verus_keep_ghost)]
    proof! { lemma_pte_clear_faults(m, a, va); }
    #[cfg(verus_keep_ghost)]
    proof_with! { |= Ghost(after_set) }
    ()
}

#[cfg(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none")))]
#[inline]
fn invlpg(va: u64) {
    // SAFETY: `invlpg` only invalidates TLB entries; it accesses no memory.
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
}

/// Hosted builds have no TLB to invalidate.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "uefi", target_os = "none"))))]
#[inline]
fn invlpg(_va: u64) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_and_clear_store() {
        let mut slot = 0u64;
        pte_set(&mut slot, 0x5000, 0x7067);
        assert_eq!(slot, 0x7067);
        pte_set_noflush(&mut slot, 0x8067);
        assert_eq!(slot, 0x8067);
        pte_clear(&mut slot, 0x5000);
        assert_eq!(slot, 0);
    }
}
