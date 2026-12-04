//! AP stack-top arithmetic for `smp.rs` (`start_aps`).
//!
//! Verus (root `crates/hal/verus/smp_stack.rs`, every page-aligned base and
//! any page count whose end does not wrap): the top is 16-byte aligned, at or
//! above the base, and leaves 16 bytes inside the allocation (Kani had
//! `pages <= 64`, `base < 2^52`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// 16-byte-aligned top of a `pages`-page AP stack at `base`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        base % 4096 == 0,
        pages >= 1,
        base + pages * 4096 <= u64::MAX,
    ensures
        r % 16 == 0,
        base <= r,
        r + 16 <= base + pages * 4096,
))]
pub const fn ap_stack_top(base: u64, pages: u64) -> u64 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(pages * 4096 >= 4096) by (nonlinear_arith) requires pages >= 1;
        let e = (base + pages * 4096 - 16) as u64;
        assert((e & !0xFu64) <= e && (e & !0xFu64) % 16 == 0 && e - (e & !0xFu64) < 16) by (bit_vector);
        assert(e % 16 == 0) by (nonlinear_arith)
            requires e == base + pages * 4096 - 16, base % 4096 == 0;
        assert(e & !0xFu64 == e) by (bit_vector) requires e % 16 == 0;
    }
    (base + pages * 4096 - 16) & !0xF
}
