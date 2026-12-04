//! Pure address logic behind `PageBuf::as_slice`/`as_mut_slice`.
//!
//! Each view is `from_raw_parts(view_base(frame, offset), PAGE)`. Verus (root
//! `crates/hal/verus/pagebuf_view.rs`, every input) proves that the view
//! exists only for a real, page-aligned, non-placeholder frame, that it covers
//! exactly the direct-map image of that one frame with no wraparound, and
//! (`lemma_views_disjoint`) that the views of two distinct frames never
//! overlap. Together with linear `PhysFrame` ownership (no `Clone`, private
//! field, mint sites gated by `check-frame-mints.sh`) and `&self`/`&mut self`
//! on the accessors, no two live slices alias unless both are shared borrows
//! of the same `PageBuf`. Trusted: the direct map is present and maps
//! `offset + pa` to `pa` (set up by `paging::init`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PAGE: u64 = 4096;

/// Kernel-virtual base of the view of `frame` under direct-map `offset`, or
/// `None` for the placeholder (0), a misaligned token, or an image that would
/// wrap the address space.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() == (frame != 0 && frame % PAGE == 0
            && frame as int + offset as int + PAGE as int <= u64::MAX as int),
        r.is_some() ==> r.unwrap() as int == frame as int + offset as int,
))]
pub fn view_base(frame: u64, offset: u64) -> Option<u64> {
    if frame == 0 || frame % PAGE != 0 {
        return None;
    }
    match frame.checked_add(offset) {
        Some(v) if v <= u64::MAX - PAGE => Some(v),
        _ => None,
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Views of distinct page-aligned frames under the same direct map are
/// disjoint byte ranges.
pub proof fn lemma_views_disjoint(a: u64, b: u64, offset: u64)
    requires
        a % PAGE == 0, b % PAGE == 0, a != b,
    ensures
        a as int + offset as int + PAGE as int <= b as int + offset as int
        || b as int + offset as int + PAGE as int <= a as int + offset as int,
{
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_placeholder_misaligned_and_wrap() {
        assert_eq!(view_base(0, 0), None);
        assert_eq!(view_base(0x1001, 0), None);
        assert_eq!(view_base(0x1000, u64::MAX - 0x1000), None);
        assert_eq!(
            view_base(0x2000, 0xffff_8000_0000_0000),
            Some(0xffff_8000_0000_2000)
        );
    }
}
