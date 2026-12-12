//! Interrupt isolation plan for VT-d and AMD-Vi interrupt remapping, used by
//! `iommu::hw::msi_route` / `msi_unroute`.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/irte_plan.rs`)
//! for every input. Proved:
//! - encoders: [`vtd_irte`] decodes ([`decode_vtd_irte`]) to exactly the
//!   granted `(vector, dest, sid)` with full source-id validation (SVT=01,
//!   SQ=00); the retired / all-zero entry decodes to nothing; [`amd_irte`]
//!   round-trips through [`decode_amd_irte`]; remappable MSI handles
//!   round-trip ([`vtd_msi_handle`]);
//! - vector policy: [`vector_assignable`] admits only the device vector, so
//!   no grant can name an exception vector, the LAPIC timer, the TLB
//!   shootdown or reschedule IPI, or the spurious vector
//!   ([`lemma_reserved_vectors_unassignable`]);
//! - per-entry life cycle [`IrteSlot`]: `Free -> Live(grant) -> Draining ->
//!   Free`, where `Draining -> Free` needs a completed interrupt-entry-cache
//!   invalidation ([`irte_drained`]) and only a `Free` entry can be
//!   allocated ([`irte_alloc`]). Against a hardware model in which the IOMMU
//!   may serve an interrupt from either the table entry or its cached copy
//!   (and may cache the entry at any time), [`safe`] is preserved by every
//!   transition ([`lemma_alloc_safe`], [`lemma_retire_safe`],
//!   [`lemma_drain_safe`], [`lemma_cache_fill_safe`]), and in a safe state
//!   an interrupt is delivered only for the entry's own grant: requester
//!   `sid`, granted vector, granted destination
//!   ([`lemma_isolation`]). So a device cannot inject another device's (or
//!   tenant's) vector, nor any kernel vector, and a reused entry can never
//!   serve its previous owner's stale cached routing.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
/// Hardware meaning of a VT-d IRTE (what [`decode_vtd_irte`] computes).
pub open spec fn vtd_view(lo: u64, hi: u64) -> Option<(u8, u8, u16)> {
    if lo & 1 == 0 || lo & 0b1111_1100 != 0 || lo & (1u64 << 15) != 0 || (hi >> 16) & 0xf != 0b0100 {
        None
    } else {
        Some((((lo >> 16) & 0xff) as u8, ((lo >> 40) & 0xff) as u8, (hi & 0xffff) as u16))
    }
}

/// Hardware meaning of an AMD-Vi basic IRTE.
pub open spec fn amd_view(e: u32) -> Option<(u8, u8)> {
    if e & 1 == 0 || e & 0b1_1110 != 0 || e >> 24 != 0 {
        None
    } else {
        Some((((e >> 16) & 0xff) as u8, ((e >> 8) & 0xff) as u8))
    }
}

/// IRTE handle selected by a remappable MSI address.
pub open spec fn handle_view(addr: u32) -> Option<u16> {
    if addr & 0xFFF0_0000 != 0xFEE0_0000 || addr & (1u32 << 4) == 0 {
        None
    } else {
        Some((((addr >> 5) & 0x7fff) | (((addr >> 2) & 1) << 15)) as u16)
    }
}

/// Spec of [`vector_assignable`].
pub open spec fn assignable(v: u8) -> bool {
    v == DEVICE_IRQ_VECTOR
}

/// xAPIC id `dest` is in the 256-bit mask `m`.
pub open spec fn dest_in(m: Seq<u64>, dest: u8) -> bool {
    (m[(dest / 64) as int] >> ((dest % 64) as u64)) & 1 == 1
}
}

/// Kernel interrupt vectors (mirrors of the HAL constants; `iommu.rs` pins
/// each to its source with a `const` assertion).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EXCEPTION_VECTORS_END: u8 = 0x20;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LAPIC_TIMER_VECTOR: u8 = 0x20;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const TLB_VECTOR: u8 = 0xF2;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const DEVICE_IRQ_VECTOR: u8 = 0xF3;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RESCHED_VECTOR: u8 = 0xF4;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const SPURIOUS_VECTOR: u8 = 0xFF;

/// A device grant may only name the device vector.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (v == DEVICE_IRQ_VECTOR),
))]
pub const fn vector_assignable(v: u8) -> bool {
    v == DEVICE_IRQ_VECTOR
}

#[cfg(verus_keep_ghost)]
verus! {
/// No exception, timer, IPI or spurious vector can ever be granted.
pub proof fn lemma_reserved_vectors_unassignable(v: u8)
    requires
        v < EXCEPTION_VECTORS_END || v == LAPIC_TIMER_VECTOR || v == TLB_VECTOR
            || v == RESCHED_VECTOR || v == SPURIOUS_VECTOR,
    ensures !assignable(v),
{
}
}

/// VT-d remapped-format IRTE `(lo, hi)`: present, physical destination mode,
/// edge triggered, fixed delivery, `vector` to xAPIC `dest`, and source-id
/// validation (SVT=01, SQ=00) so only requester `sid` may use the entry.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures vtd_view(r.0, r.1) == Some((vector, dest, sid)),
))]
pub const fn vtd_irte(vector: u8, dest: u8, sid: u16) -> (u64, u64) {
    let lo = 1 | ((vector as u64) << 16) | ((dest as u64) << 40);
    let hi = (sid as u64) | (1 << 18);
    #[cfg(verus_keep_ghost)]
    proof! {
        let (v, d, s) = (vector as u64, dest as u64, sid as u64);
        assert(lo & 1 != 0 && lo & 0b1111_1100u64 == 0 && lo & (1u64 << 15) == 0
            && (lo >> 16) & 0xffu64 == v && (lo >> 40) & 0xffu64 == d) by (bit_vector)
            requires lo == 1u64 | (v << 16) | (d << 40), v < 256, d < 256;
        assert((hi >> 16) & 0xfu64 == 0b0100u64 && hi & 0xffffu64 == s) by (bit_vector)
            requires hi == s | (1u64 << 18), s < 65536;
    }
    (lo, hi)
}

/// Entry words written to retire an IRTE: not present.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const VTD_IRTE_RETIRED: (u64, u64) = (0, 0);

/// Decode an IRTE to `(vector, dest, sid)` only if it is present, fixed /
/// physical / edge, and validates the full 16-bit requester id. Any other
/// entry (including the all-zero not-present entry) yields `None`: no
/// interrupt can be produced from it for an arbitrary requester.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == vtd_view(lo, hi),
        lo & 1 == 0 ==> r is None,
))]
pub const fn decode_vtd_irte(lo: u64, hi: u64) -> Option<(u8, u8, u16)> {
    if lo & 1 == 0 || lo & 0b1111_1100 != 0 || lo & (1 << 15) != 0 || (hi >> 16) & 0xf != 0b0100 {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((lo >> 16) & 0xffu64 <= 0xff && (lo >> 40) & 0xffu64 <= 0xff
            && hi & 0xffffu64 <= 0xffff) by (bit_vector);
    }
    Some((
        ((lo >> 16) & 0xff) as u8,
        ((lo >> 40) & 0xff) as u8,
        (hi & 0xffff) as u16,
    ))
}

/// AMD-Vi basic-format (32-bit) IRTE: RemapEn, fixed delivery, physical
/// destination mode, `vector` to xAPIC `dest`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures amd_view(r) == Some((vector, dest)),
))]
pub const fn amd_irte(vector: u8, dest: u8) -> u32 {
    let e = 1 | (dest as u32) << 8 | (vector as u32) << 16;
    #[cfg(verus_keep_ghost)]
    proof! {
        let (v, d) = (vector as u32, dest as u32);
        assert(e & 1 != 0 && e & 0b1_1110u32 == 0 && e >> 24 == 0
            && (e >> 16) & 0xffu32 == v && (e >> 8) & 0xffu32 == d) by (bit_vector)
            requires e == 1u32 | (d << 8) | (v << 16), v < 256, d < 256;
    }
    e
}

/// Decode an AMD-Vi basic IRTE to `(vector, dest)` only if RemapEn is set,
/// it is not suppressed, fixed delivery, physical destination, and the
/// reserved top byte is clear. The all-zero entry yields `None`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == amd_view(e), e & 1 == 0 ==> r is None,
))]
pub const fn decode_amd_irte(e: u32) -> Option<(u8, u8)> {
    if e & 1 == 0 || e & 0b1_1110 != 0 || e >> 24 != 0 {
        return None;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((e >> 16) & 0xffu32 <= 0xff && (e >> 8) & 0xffu32 <= 0xff) by (bit_vector);
    }
    Some((((e >> 16) & 0xff) as u8, ((e >> 8) & 0xff) as u8))
}

/// Remappable-format MSI address/data for IRTE `handle` (SHV = 0). The
/// address stays in the 0xFEEx_xxxx interrupt window with bit 4 (format) set,
/// which VT-d routes through the IRTE instead of the compatibility path.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures handle_view(r.0) == Some(handle), r.1 == 0,
))]
pub const fn vtd_msi_remappable(handle: u16) -> (u32, u32) {
    let h = handle as u32;
    let a = 0xFEE0_0000 | ((h & 0x7fff) << 5) | (1 << 4) | ((h >> 15) << 2);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(a & 0xFFF0_0000u32 == 0xFEE0_0000u32 && a & (1u32 << 4) != 0
            && (((a >> 5) & 0x7fffu32) | (((a >> 2) & 1u32) << 15)) == h) by (bit_vector)
            requires a == 0xFEE0_0000u32 | ((h & 0x7fffu32) << 5) | (1u32 << 4) | ((h >> 15) << 2),
                h < 65536;
    }
    (a, 0)
}

/// IRTE handle a remappable-format MSI address selects, `None` for
/// compatibility format or an address outside the interrupt window.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == handle_view(addr),
))]
pub const fn vtd_msi_handle(addr: u32) -> Option<u16> {
    if addr & 0xFFF0_0000 != 0xFEE0_0000 || addr & (1 << 4) == 0 {
        return None;
    }
    let h = ((addr >> 5) & 0x7fff) | (((addr >> 2) & 1) << 15);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((addr >> 5) & 0x7fffu32) | (((addr >> 2) & 1u32) << 15) <= 0xffff) by (bit_vector);
    }
    Some(h as u16)
}

/// What one interrupt-table entry grants: requests from `sid` with this
/// `vector` to this `dest`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IrqGrant {
    pub sid: u16,
    pub vector: u8,
    pub dest: u8,
}

/// Life cycle of one interrupt-table entry (VT-d IRTE handle, or the private
/// AMD-Vi IRT of one DeviceID).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrteSlot {
    /// Not present in memory and not in the interrupt entry cache.
    Free,
    /// Present in memory for exactly this grant.
    Live(IrqGrant),
    /// Cleared in memory; the hardware may still hold the cached grant until
    /// an interrupt-entry-cache invalidation completes.
    Draining(IrqGrant),
}

/// Allocate entry `s` for device `owner_sid` (the requester id the IOMMU
/// attached), `vector` to `dest`: only a `Free` entry, only an assignable
/// vector, only a destination in the owner's CPU set `dests` (256-bit xAPIC
/// id mask). Returns the new state and the VT-d entry words to store (high
/// quadword first, then low, then invalidate).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r matches Some((n, lo, hi)) ==> s == IrteSlot::Free && assignable(vector)
            && dest_in(dests@, dest)
            && n == IrteSlot::Live(IrqGrant { sid: owner_sid, vector, dest })
            && vtd_view(lo, hi) == Some((vector, dest, owner_sid)),
        r is None ==> s != IrteSlot::Free || !assignable(vector) || !dest_in(dests@, dest),
))]
pub const fn irte_alloc(
    s: IrteSlot,
    owner_sid: u16,
    vector: u8,
    dest: u8,
    dests: &[u64; 4],
) -> Option<(IrteSlot, u64, u64)> {
    match s {
        IrteSlot::Free => {}
        _ => return None,
    }
    if !vector_assignable(vector) || !dest_allowed(dests, dest) {
        return None;
    }
    let (lo, hi) = vtd_irte(vector, dest, owner_sid);
    Some((
        IrteSlot::Live(IrqGrant {
            sid: owner_sid,
            vector,
            dest,
        }),
        lo,
        hi,
    ))
}

/// Whether xAPIC id `dest` is in the 256-bit mask `dests`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == dest_in(dests@, dest),
))]
pub const fn dest_allowed(dests: &[u64; 4], dest: u8) -> bool {
    (dests[(dest / 64) as usize] >> (dest % 64) as u64) & 1 == 1
}

/// The single-CPU destination mask `{dest}`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures dest_in(r@, dest),
        forall|other: u8| #[trigger] dest_in(r@, other) ==> other == dest,
))]
pub const fn dest_mask_one(dest: u8) -> [u64; 4] {
    let s = (dest % 64) as u64;
    let b = 1u64 << s;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((b >> s) & 1 == 1) by (bit_vector) requires b == 1u64 << s, s < 64;
        assert forall|t: u64| t < 64 && ((b >> t) & 1 == 1) implies t == s by {
            assert(t == s) by (bit_vector) requires b == 1u64 << s, s < 64, t < 64, (b >> t) & 1 == 1;
        }
        assert forall|t: u64| t < 64 implies ((0u64 >> t) & 1 != 1) by {
            assert((0u64 >> t) & 1 != 1) by (bit_vector) requires t < 64;
        }
    }
    match dest / 64 {
        0 => [b, 0, 0, 0],
        1 => [0, b, 0, 0],
        2 => [0, 0, b, 0],
        _ => [0, 0, 0, b],
    }
}

/// Retire a `Live` entry: the caller stores [`VTD_IRTE_RETIRED`] (or points
/// the AMD-Vi DTE back at the shared deny-all table) and must then complete
/// an interrupt-entry-cache invalidation before [`irte_drained`].
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r matches Some(n) ==> (s matches IrteSlot::Live(g) && n == IrteSlot::Draining(g)),
        r is None ==> !(s matches IrteSlot::Live(_)),
))]
pub const fn irte_retire(s: IrteSlot) -> Option<IrteSlot> {
    match s {
        IrteSlot::Live(g) => Some(IrteSlot::Draining(g)),
        _ => None,
    }
}

/// After the invalidation for a retired entry: `Draining` becomes `Free`
/// only if the invalidation completed (`inv_done`); anything else stays.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == IrteSlot::Free ==> s == IrteSlot::Free || (inv_done && (s matches IrteSlot::Draining(_))),
        r != s ==> (inv_done && (s matches IrteSlot::Draining(_)) && r == IrteSlot::Free),
))]
pub const fn irte_drained(s: IrteSlot, inv_done: bool) -> IrteSlot {
    match s {
        IrteSlot::Draining(_) => {
            if inv_done {
                IrteSlot::Free
            } else {
                s
            }
        }
        _ => s,
    }
}

#[cfg(verus_keep_ghost)]
verus! {
/// Hardware view of one entry: what the table memory decodes to, and what
/// the interrupt entry cache may still hold. Either may serve a request.
pub struct HwEntry {
    pub mem: Option<(u8, u8, u16)>,
    pub cache: Option<(u8, u8, u16)>,
}

pub open spec fn route(g: IrqGrant) -> (u8, u8, u16) {
    (g.vector, g.dest, g.sid)
}

/// The IOMMU delivers `vector` to `dest` for a request from `req_sid` if the
/// memory or cached entry matches with full source-id validation.
pub open spec fn fires(hw: HwEntry, req_sid: u16, vector: u8, dest: u8) -> bool {
    hw.mem == Some((vector, dest, req_sid)) || hw.cache == Some((vector, dest, req_sid))
}

/// Ownership invariant tying the software slot to the hardware entry.
pub open spec fn safe(s: IrteSlot, hw: HwEntry) -> bool {
    match s {
        IrteSlot::Free => hw.mem is None && hw.cache is None,
        IrteSlot::Live(g) => assignable(g.vector) && hw.mem == Some(route(g))
            && (hw.cache is None || hw.cache == Some(route(g))),
        IrteSlot::Draining(g) => assignable(g.vector) && hw.mem is None
            && (hw.cache is None || hw.cache == Some(route(g))),
    }
}

/// Boot: a zeroed table and an invalidated cache are safe with every slot free.
pub proof fn lemma_boot_safe()
    ensures safe(IrteSlot::Free, HwEntry { mem: vtd_view(0, 0), cache: None }),
{
    lemma_retired_not_present();
}

/// The retired / zeroed entry is not present.
pub proof fn lemma_retired_not_present()
    ensures vtd_view(VTD_IRTE_RETIRED.0, VTD_IRTE_RETIRED.1) is None, vtd_view(0, 0) is None,
{
    assert(0u64 & 1u64 == 0) by (bit_vector);
}

/// Isolation: in a safe state an interrupt fires only for the slot's own
/// grant (requester, vector, destination), never a reserved vector.
pub proof fn lemma_isolation(s: IrteSlot, hw: HwEntry, req_sid: u16, vector: u8, dest: u8)
    requires safe(s, hw), fires(hw, req_sid, vector, dest),
    ensures
        match s {
            IrteSlot::Free => false,
            IrteSlot::Live(g) => g.sid == req_sid && g.vector == vector && g.dest == dest,
            IrteSlot::Draining(g) => g.sid == req_sid && g.vector == vector && g.dest == dest,
        },
        vector == DEVICE_IRQ_VECTOR,
        vector != TLB_VECTOR && vector != RESCHED_VECTOR && vector != LAPIC_TIMER_VECTOR
            && vector != SPURIOUS_VECTOR && vector >= EXCEPTION_VECTORS_END,
{
}

/// Allocation: store `(lo, hi)` from [`irte_alloc`] (cache unchanged).
pub proof fn lemma_alloc_safe(s: IrteSlot, hw: HwEntry, n: IrteSlot, lo: u64, hi: u64, owner_sid: u16, vector: u8, dest: u8)
    requires
        safe(s, hw),
        s == IrteSlot::Free && assignable(vector)
            && n == IrteSlot::Live(IrqGrant { sid: owner_sid, vector, dest })
            && vtd_view(lo, hi) == Some((vector, dest, owner_sid)),
    ensures safe(n, HwEntry { mem: vtd_view(lo, hi), cache: hw.cache }),
{
}

/// Retire: store [`VTD_IRTE_RETIRED`] (cache unchanged).
pub proof fn lemma_retire_safe(s: IrteSlot, hw: HwEntry, n: IrteSlot)
    requires safe(s, hw), s matches IrteSlot::Live(g) && n == IrteSlot::Draining(g),
    ensures safe(n, HwEntry { mem: vtd_view(0, 0), cache: hw.cache }),
{    lemma_retired_not_present();
}

/// Completed invalidation empties the cache; [`irte_drained`] keeps safety.
pub proof fn lemma_drain_safe(s: IrteSlot, hw: HwEntry, inv_done: bool, n: IrteSlot)
    requires
        safe(s, hw),
        n == s || (inv_done && (s matches IrteSlot::Draining(_)) && n == IrteSlot::Free),
    ensures safe(n, if inv_done { HwEntry { mem: hw.mem, cache: None } } else { hw }),
{
}

/// The IOMMU may cache the current memory entry at any time.
pub proof fn lemma_cache_fill_safe(s: IrteSlot, hw: HwEntry)
    requires safe(s, hw),
    ensures safe(s, HwEntry { mem: hw.mem, cache: hw.mem }),
{
}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_vectors_refused_and_reuse_needs_drain() {
        let all = [u64::MAX; 4];
        for v in [
            0u8,
            0x1f,
            LAPIC_TIMER_VECTOR,
            TLB_VECTOR,
            RESCHED_VECTOR,
            SPURIOUS_VECTOR,
        ] {
            assert!(irte_alloc(IrteSlot::Free, 0x18, v, 0, &all).is_none());
        }
        let (live, lo, hi) = irte_alloc(IrteSlot::Free, 0x18, DEVICE_IRQ_VECTOR, 2, &all).unwrap();
        assert_eq!(decode_vtd_irte(lo, hi), Some((DEVICE_IRQ_VECTOR, 2, 0x18)));
        assert!(irte_alloc(live, 0x20, DEVICE_IRQ_VECTOR, 2, &all).is_none());
        let d = irte_retire(live).unwrap();
        assert!(irte_alloc(d, 0x20, DEVICE_IRQ_VECTOR, 2, &all).is_none());
        assert_eq!(irte_drained(d, false), d);
        let f = irte_drained(d, true);
        assert_eq!(f, IrteSlot::Free);
        assert!(irte_alloc(f, 0x20, DEVICE_IRQ_VECTOR, 2, &dest_mask_one(3)).is_none());
        assert!(irte_alloc(f, 0x20, DEVICE_IRQ_VECTOR, 200, &dest_mask_one(200)).is_some());
        assert_eq!(
            decode_amd_irte(amd_irte(DEVICE_IRQ_VECTOR, 7)),
            Some((DEVICE_IRQ_VECTOR, 7))
        );
        assert_eq!(decode_amd_irte(0), None);
    }
}
