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
//! Permissions follow Lean `allowed` (W with CR0.WP, U, SMAP/AC, PKRU
//! access/write-disable on user pages); [`walk_slot`] also yields the W/U
//! accumulated above the leaf. A/D follow Lean `walkL`/`xmiss`/`hitOk`: a
//! walk sets A on the present leaf and D on a permitted write; a write
//! through a cached entry without D re-walks ([`access_mem`]).
//! `lemma_pte_set_{readonly,supervisor,pkey}`, `lemma_walk_sets_ad`,
//! `lemma_pte_clear_no_ad`, `lemma_noflush_clean_write_faults` are the
//! extensions.
//!
//! Not modelled (vs Lean): A bits on upper-level entries (abstracted in
//! `walk_slot`), XD/SMEP (fetches), paging-structure caches, other CPUs
//! (shootdown is G8).

#[cfg(verus_keep_ghost)]
use vstd::arithmetic::power2::pow2;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Global-page TLB tag (Lean `GTAG`): never equal to a real PCID (< 4096).
pub open spec fn gtag() -> nat { 4096 }

pub open spec fn vpn(va: u64) -> nat { (va / 4096) as nat }

pub open spec fn present(e: u64) -> bool { e & 1 == 1 }

/// Lean `wBit` / `uBit` / `aBit` / `dBit` (bits 1, 2, 5, 6).
pub open spec fn w_bit(e: u64) -> bool { e & 2 == 2 }
pub open spec fn u_bit(e: u64) -> bool { e & 4 == 4 }
pub open spec fn a_bit(e: u64) -> bool { e & 32 == 32 }
pub open spec fn d_bit(e: u64) -> bool { e & 64 == 64 }

/// Lean `setA` / `setD`: the hardware sets the accessed / dirty bit.
pub open spec fn set_a(e: u64) -> u64 { e | 32 }
pub open spec fn set_d(e: u64) -> u64 { e | 64 }

/// Lean `pkOf`: protection key, bits 59..62.
pub open spec fn pk_of(e: u64) -> nat { ((e >> 59u64) & 15) as nat }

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
    /// Current privilege level (3 = user), `CR4.SMAP`, `RFLAGS.AC`, `PKRU`.
    pub cpl: nat,
    pub smap: bool,
    pub ac: bool,
    pub pkru: nat,
}

/// The level-0 slot the hardware walk of `va` reaches in `mem`, if any,
/// with the W and U permissions accumulated above it (Lean
/// `pre mem va 0 3 root true true false = some (b0, w0, u0, _)`,
/// slot `b0 + idx va 0`).
pub uninterp spec fn walk_slot(mem: Map<int, u64>, va: u64) -> Option<(int, bool, bool)>;

/// Lean `allowed` (SDM 4.6, CR0.WP on): writes need W; user mode needs U;
/// SMAP blocks supervisor data access to user pages unless AC; on user
/// pages PKRU's access-disable bit blocks all access, write-disable writes.
pub open spec fn allowed(m: Mach, wr: bool, w: bool, u: bool, pk: nat) -> bool {
    let user = m.cpl == 3;
    (!wr || w) && (!user || u) && !(m.smap && !user && u && !m.ac)
        && (!u || (m.pkru / pow2(2 * pk) % 2 == 0
            && (!wr || m.pkru / pow2(2 * pk + 1) % 2 == 0)))
}

pub open spec fn hit(m: Mach, va: u64) -> Option<u64> {
    if m.tlb.dom().contains((m.pcid, vpn(va))) {
        Some(m.tlb[(m.pcid, vpn(va))])
    } else if m.tlb.dom().contains((gtag(), vpn(va))) {
        Some(m.tlb[(gtag(), vpn(va))])
    } else {
        None
    }
}

/// Lean `hitOk`: a usable TLB hit; a write through a cached entry whose D
/// bit is clear re-walks (to set D).
pub open spec fn hit_ok(m: Mach, va: u64, wr: bool) -> bool {
    match hit(m, va) {
        Some(v) => !wr || d_bit(v),
        None => false,
    }
}

/// The leaf the walk of `va` reaches, with effective W and U.
pub open spec fn walk_leaf(m: Mach, va: u64) -> Option<(int, bool, bool)> {
    match walk_slot(m.mem, va) {
        Some((a, w0, u0)) => if m.mem.dom().contains(a) && present(m.mem[a]) {
            Some((a, w0 && w_bit(m.mem[a]), u0 && u_bit(m.mem[a])))
        } else {
            None
        },
        None => None,
    }
}

/// Translation of `va` for a read (`wr = false`) or write (Lean
/// `(xlate s va wr).1`; user range, no paging-structure caches).
pub open spec fn xlate(m: Mach, va: u64, wr: bool) -> Option<int> {
    if hit_ok(m, va, wr) {
        let v = hit(m, va)->Some_0;
        if allowed(m, wr, w_bit(v), u_bit(v), pk_of(v)) {
            Some(frame_of(v) + va % 4096)
        } else {
            None
        }
    } else {
        match walk_leaf(m, va) {
            Some((a, w, u)) => if allowed(m, wr, w, u, pk_of(m.mem[a])) {
                Some(frame_of(m.mem[a]) + va % 4096)
            } else {
                None
            },
            None => None,
        }
    }
}

/// Entry memory after the access (Lean `(xlate s va wr).2.2.2`, leaf
/// only): a walk sets A on the present leaf it reads, and D when it
/// completes a permitted write. A usable TLB hit writes nothing.
pub open spec fn access_mem(m: Mach, va: u64, wr: bool) -> Map<int, u64> {
    if hit_ok(m, va, wr) {
        m.mem
    } else {
        match walk_leaf(m, va) {
            Some((a, w, u)) => if wr && allowed(m, wr, w, u, pk_of(m.mem[a])) {
                m.mem.insert(a, set_d(set_a(m.mem[a])))
            } else {
                m.mem.insert(a, set_a(m.mem[a]))
            },
            None => m.mem,
        }
    }
}

/// Lean `pteSet_post` (registers elided).
pub open spec fn pte_set_post(m: Mach, a: int, va: u64, e: u64) -> Mach {
    Mach {
        mem: m.mem.insert(a, e),
        tlb: m.tlb.remove((m.pcid, vpn(va))).remove((gtag(), vpn(va))),
        ..m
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

/// Lean `pteClear_faults` (reads and writes).
pub proof fn lemma_pte_clear_faults(m: Mach, a: int, va: u64, wr: bool)
    requires walk_slot(m.mem.insert(a, 0), va) matches Some((s, _, _)) && s == a,
    ensures xlate(pte_set_post(m, a, va, 0), va, wr) is None,
{
    assert(0u64 & 1 == 0) by (bit_vector);
}

/// Hardware never sets A or D in a cleared entry: after `pte_clear`, an
/// access of `va` leaves the slot 0, so the entry the kernel read back
/// before the clear carries the final A/D state.
pub proof fn lemma_pte_clear_no_ad(m: Mach, a: int, va: u64, wr: bool)
    requires walk_slot(m.mem.insert(a, 0), va) matches Some((s, _, _)) && s == a,
    ensures access_mem(pte_set_post(m, a, va, 0), va, wr)[a] == 0,
{
    assert(0u64 & 1 == 0) by (bit_vector);
}

/// Lean `pteSet_maps`, with the permission hypothesis `hal`.
pub proof fn lemma_pte_set_maps(m: Mach, a: int, va: u64, e: u64, wr: bool, w0: bool, u0: bool)
    requires
        walk_slot(m.mem.insert(a, e), va) == Some((a, w0, u0)),
        present(e),
        allowed(m, wr, w0 && w_bit(e), u0 && u_bit(e), pk_of(e)),
    ensures xlate(pte_set_post(m, a, va, e), va, wr) == Some(frame_of(e) + va % 4096),
{
}

/// W: a write to a page whose new entry is read-only faults.
pub proof fn lemma_pte_set_readonly(m: Mach, a: int, va: u64, e: u64, w0: bool, u0: bool)
    requires walk_slot(m.mem.insert(a, e), va) == Some((a, w0, u0)), !w_bit(e),
    ensures xlate(pte_set_post(m, a, va, e), va, true) is None,
{
}

/// U: user mode cannot reach a page whose new entry is supervisor-only.
pub proof fn lemma_pte_set_supervisor(m: Mach, a: int, va: u64, e: u64, wr: bool, w0: bool, u0: bool)
    requires walk_slot(m.mem.insert(a, e), va) == Some((a, w0, u0)), !u_bit(e), m.cpl == 3,
    ensures xlate(pte_set_post(m, a, va, e), va, wr) is None,
{
}

/// PK: a user page whose key is access-disabled in PKRU is unreachable.
pub proof fn lemma_pte_set_pkey(m: Mach, a: int, va: u64, e: u64, wr: bool, w0: bool, u0: bool)
    requires
        walk_slot(m.mem.insert(a, e), va) == Some((a, w0, u0)),
        u0 && u_bit(e),
        m.pkru / pow2(2 * pk_of(e)) % 2 == 1,
    ensures xlate(pte_set_post(m, a, va, e), va, wr) is None,
{
}

/// PKRU WD alone makes an otherwise writable user mapping read-only.
/// A denied write must not dirty a clean leaf.
pub proof fn lemma_pte_set_pkey_write_disable(m: Mach, a: int, va: u64, e: u64)
    requires
        walk_slot(m.mem.insert(a, e), va) == Some((a, true, true)),
        m.cpl == 3, present(e), w_bit(e), u_bit(e),
        m.pkru / pow2(2 * pk_of(e)) % 2 == 0,
        m.pkru / pow2(2 * pk_of(e) + 1) % 2 == 1,
    ensures
        xlate(pte_set_post(m, a, va, e), va, false) == Some(frame_of(e) + va % 4096),
        xlate(pte_set_post(m, a, va, e), va, true) is None,
        d_bit(access_mem(pte_set_post(m, a, va, e), va, true)[a]) == d_bit(e),
{
    assert(((e | 32) & 64) == (e & 64)) by (bit_vector);
}

/// A/D: a walk that reaches a present leaf sets its A bit, and a write it
/// permits also sets D.
pub proof fn lemma_walk_sets_ad(m: Mach, va: u64, wr: bool)
    requires !hit_ok(m, va, wr), walk_leaf(m, va) is Some,
    ensures ({
        let a = walk_leaf(m, va)->Some_0.0;
        &&& a_bit(access_mem(m, va, wr)[a])
        &&& (wr && xlate(m, va, wr) is Some ==> d_bit(access_mem(m, va, wr)[a]))
    }),
{
    let e = m.mem[walk_leaf(m, va)->Some_0.0];
    assert((e | 32) & 32 == 32) by (bit_vector);
    assert(((e | 32) | 64) & 32 == 32 && ((e | 32) | 64) & 64 == 64) by (bit_vector);
}

/// Lean `noflush_stale`.
pub proof fn lemma_noflush_stale(m: Mach, a: int, e: u64, va: u64, wr: bool)
    requires hit_ok(m, va, wr),
    ensures xlate(noflush_post(m, a, e), va, wr) == xlate(m, va, wr),
{
}

/// D: a stale TLB entry without D does not carry a write. The write
/// re-walks, so after clearing the slot without `invlpg` it faults.
pub proof fn lemma_noflush_clean_write_faults(m: Mach, a: int, va: u64)
    requires
        hit(m, va) matches Some(v) && !d_bit(v),
        walk_slot(m.mem.insert(a, 0), va) matches Some((s, _, _)) && s == a,
    ensures xlate(noflush_post(m, a, 0), va, true) is None,
{
    assert(0u64 & 1 == 0) by (bit_vector);
}

/// Lean `stale_witness`: page 5 cached as frame 0x7000 (W, D set), its
/// entry cleared without `invlpg`, still translates for a read.
pub proof fn stale_witness()
    ensures ({
        let m = Mach {
            mem: Map::empty(), tlb: Map::empty().insert((0nat, 5nat), 0x7042u64), pcid: 0,
            cpl: 0, smap: true, ac: false, pkru: 0,
        };
        xlate(noflush_post(m, 0x9000, 0), 20480u64, false) == Some(0x7000int)
    }),
{
    let m = Mach {
        mem: Map::empty(), tlb: Map::empty().insert((0nat, 5nat), 0x7042u64), pcid: 0,
        cpl: 0, smap: true, ac: false, pkru: 0,
    };
    assert(vpn(20480u64) == 5);
    assert(hit(noflush_post(m, 0x9000, 0), 20480u64) == Some(0x7042u64));
    assert(0x7042u64 & 4 == 0) by (bit_vector);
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
    requires walk_slot(m.mem.insert(a, 0), va) matches Some((s, _, _)) && s == a,
    ensures
        *final(entry) == 0,
        after@ == pte_set_post(m, a, va, 0),
        xlate(after@, va, false) is None,
        xlate(after@, va, true) is None,
        access_mem(after@, va, true)[a] == 0,
))]
pub fn pte_clear(entry: &mut u64, va: u64) {
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost mut after_set: Mach; }
    #[cfg(verus_keep_ghost)]
    proof_with! { Ghost(m), Ghost(a) => Ghost(after_set) }
    pte_set(entry, va, 0);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_pte_clear_faults(m, a, va, false);
        lemma_pte_clear_faults(m, a, va, true);
        lemma_pte_clear_no_ad(m, a, va, true);
    }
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
