//! KPTI shadow PML4 construction and user-slot refresh. The exact loops used
//! by the hardware adapter are verified against `pt_core::TableMemory`.
use super::pt_core::{KERNEL_HALF_SLOT, TableMemory, p4_index};
#[cfg(verus_keep_ghost)]
use super::pt_core::{on_path, pe, sidx, tbl, view};
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {
/// A fresh PML4 inherits entries bit-for-bit; all other tables stay intact.
/// No assumptions about which entries are present or what permissions they carry.
pub(crate) open spec fn filled<M: TableMemory>(o: M, f: M, dst: u64, root: u64, tmpl: u64) -> bool {
    &&& forall|i: usize| i < 512 ==> #[trigger] f.entry(dst, i) ==
        o.entry(if i < KERNEL_HALF_SLOT { root } else { tmpl }, i)
    &&& forall|t: u64, i: usize| t != dst ==> #[trigger] f.entry(t, i) == o.entry(t, i)
    &&& forall|t: u64| #[trigger] f.allocated(t) == o.allocated(t)
}

/// After the top entry, the shadow follows the very same tables as the
/// selected source. Freshness matters: the source may not point back into
/// the destination being filled. This includes absent and huge entries.
proof fn same_path<M: TableMemory>(o: M, f: M, dst: u64, src: u64, va: u64, k: int)
    requires 1 <= k <= 3, !on_path(o, src, va, dst),
        f.entry(dst, sidx(va, 0)) == o.entry(src, sidx(va, 0)),
        forall|t: u64, i: usize| t != dst ==> #[trigger] f.entry(t, i) == o.entry(t, i),
    ensures tbl(f, dst, va, k) == tbl(o, src, va, k),
        pe(f, dst, va, k) == pe(o, src, va, k),
    decreases k,
{
    reveal_with_fuel(tbl, 2);
    if k > 1 {
        same_path(o, f, dst, src, va, k - 1);
        if let Some(t) = tbl(o, src, va, k - 1) {
            assert(t != dst);
            assert(f.entry(t, sidx(va, k - 1)) == o.entry(t, sidx(va, k - 1)));
        }
    } else {
        assert(tbl(f, dst, va, 0) == Some(dst));
        assert(tbl(o, src, va, 0) == Some(src));
    }
    assert(tbl(f, dst, va, k) == tbl(o, src, va, k));
    assert(tbl(o, src, va, k) != Some(dst));
}

/// For any canonical kernel address, every entry (not just the final PA)
/// agrees with the original allowlist template, including all permission bits.
pub(crate) proof fn kernel_walk_is_template<M: TableMemory>(o: M, f: M, dst: u64, root: u64, tmpl: u64, va: u64)
    requires filled(o, f, dst, root, tmpl), va >= 0xffff_8000_0000_0000u64,
        !on_path(o, tmpl, va, dst),
    ensures forall|k: int| 0 <= k <= 3 ==> #[trigger] pe(f, dst, va, k) == pe(o, tmpl, va, k),
        view(f, dst, va) == view(o, tmpl, va),
{
    assert(va >= 0xffff_8000_0000_0000u64 ==> 256 <= ((va >> 39u64) & 511u64) < 512) by(bit_vector);
    assert(f.entry(dst, sidx(va, 0)) == o.entry(tmpl, sidx(va, 0)));
    assert forall|k: int| 0 <= k <= 3 implies #[trigger] pe(f, dst, va, k) == pe(o, tmpl, va, k) by {
        if k > 0 { same_path(o, f, dst, tmpl, va, k); }
    }
    same_path(o, f, dst, tmpl, va, 3);
}
}

/// Populate an exclusively held new shadow. No allocation, stack copy or
/// change to the full root, template, or any lower-level table.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires old(m).allocated(dst), old(m).allocated(root), old(m).allocated(tmpl), dst != root, dst != tmpl,
    ensures filled(*old(m), *final(m), dst, root, tmpl),
))]
pub(crate) fn fill_shadow_in<M: TableMemory>(m: &mut M, dst: u64, root: u64, tmpl: u64) {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= 512, dst != root, dst != tmpl, m.allocated(dst), m.allocated(root), m.allocated(tmpl),
            forall|k: usize| k < i ==> #[trigger] m.entry(dst, k) == old(m).entry(if k < KERNEL_HALF_SLOT { root } else { tmpl }, k),
            forall|t: u64, k: usize| t != dst ==> #[trigger] m.entry(t, k) == old(m).entry(t, k),
            forall|t: u64| #[trigger] m.allocated(t) == old(m).allocated(t),
        decreases 512 - i,
    ))]
    while i < 512 {
        let src = if i < KERNEL_HALF_SLOT { root } else { tmpl };
        let e = m.read(src, i);
        m.write(dst, i, e);
        i += 1;
    }
}

// The hardware page walker sets Accessed independently in each PML4. Copying
// a clear A from the full root over a set A in the shadow can livelock: the
// retry sets A again and faults on the same lower-level CoW/demand page.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const PML4_ACCESSED: u64 = 1 << 5;

/// Refresh at most one user-half slot. Never touch a kernel-half entry,
/// including when a fault is reported at a canonical kernel address.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(changed =>
    requires shadow != 0 ==> old(m).allocated(shadow) && old(m).allocated(root),
    ensures
        changed == (shadow != 0 && sidx(va, 0) < KERNEL_HALF_SLOT && ((old(m).entry(shadow, sidx(va, 0)) ^ old(m).entry(root, sidx(va, 0))) & !PML4_ACCESSED) != 0),
        forall|t: u64, j: usize| #[trigger] final(m).entry(t,j) ==
            if changed && t == shadow && j == sidx(va, 0) { old(m).entry(root,j) } else { old(m).entry(t,j) },
        forall|t: u64| #[trigger] final(m).allocated(t) == old(m).allocated(t),
))]
pub(crate) fn sync_user_in<M: TableMemory>(m: &mut M, root: u64, shadow: u64, va: u64) -> bool {
    let i = p4_index(va);
    if i >= KERNEL_HALF_SLOT || shadow == 0 {
        return false;
    }
    let want = m.read(root, i);
    if (m.read(shadow, i) ^ want) & !PML4_ACCESSED == 0 {
        return false;
    }
    m.write(shadow, i, want);
    true
}
