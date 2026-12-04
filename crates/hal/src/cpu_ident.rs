//! Pure core of the per-CPU identity ([`crate::percpu::cpu_id`]): the value
//! `percpu::init_cpu` programs into IA32_TSC_AUX and how `RDTSCP`'s result is
//! turned back into a CPU index.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/cpu_ident.rs`).
//!
//! Proved (PC-1):
//! - [`aux_encode`] gives an identity only to indices `< MAX_CPUS`, and the
//!   value it returns is the index itself (no truncation);
//! - [`aux_decode`] always yields an index `< MAX_CPUS` (every per-CPU array
//!   access through `cpu_id` is in bounds) and inverts `aux_encode`, so two
//!   CPUs programmed with distinct indices never read the same identity.
//!   (The old `min(MAX_CPUS - 1)` clamp alone made CPU `MAX_CPUS` alias CPU
//!   `MAX_CPUS - 1`; out-of-range CPUs now get no identity and park.)
//!
//! What stays outside the proof, checked structurally by the host test
//! `percpu::ident_tests::identity_asm_contract`: `RDTSCP` is executed only in
//! `cpu_id` and decoded only by [`aux_decode`]; IA32_TSC_AUX is written only by
//! `init_cpu`, only with an [`aux_encode`] value; `init_cpu` runs once per CPU
//! (BSP index 0, each AP its check-in index) and an AP it refuses parks before
//! touching any per-CPU slot.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// CPUs with a per-CPU identity (and slot in every per-CPU table).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_CPUS: usize = 256;

/// IA32_TSC_AUX value identifying CPU `index`. `None`: the index has no
/// per-CPU slot, so the CPU must never run per-CPU code.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(a) => index < MAX_CPUS && a as usize == index,
            None => index >= MAX_CPUS,
        },
))]
#[inline]
pub fn aux_encode(index: usize) -> Option<u32> {
    if index < MAX_CPUS {
        Some(index as u32)
    } else {
        None
    }
}

/// CPU index from the IA32_TSC_AUX value `RDTSCP` returned. Always a valid
/// slot; exact for every value [`aux_encode`] produces.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r < MAX_CPUS,
        (aux as usize) < MAX_CPUS ==> r == aux as usize,
))]
#[inline]
pub fn aux_decode(aux: u32) -> usize {
    let a = aux as usize;
    if a < MAX_CPUS { a } else { MAX_CPUS - 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bounds() {
        for i in 0..MAX_CPUS + 4 {
            match aux_encode(i) {
                Some(a) => assert_eq!(aux_decode(a), i),
                None => assert!(i >= MAX_CPUS),
            }
        }
        for a in [0u32, 1, 255, 256, 4096, u32::MAX] {
            assert!(aux_decode(a) < MAX_CPUS);
        }
    }
}
