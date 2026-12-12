//! Pure CPU-identity logic behind `percpu::cpu_id`/`percpu::init_cpu`.
//!
//! The asm in `percpu` is two instructions whose register contract is fixed
//! here: `init_cpu` executes `wrmsr` with ECX = [`TSC_AUX_MSR`] and
//! EDX:EAX = [`tsc_aux_regs`]`(index)`; `cpu_id` executes `rdtscp` and maps
//! the ECX it returns (IA32_TSC_AUX) through [`id_from_aux`]. RDTSCP is only
//! used when [`rdtscp_supported`] holds for CPUID 0x8000_0001 EDX.
//!
//! Verus (root `crates/hal/verus/percpu_id.rs`, every input): `cpu_id` is
//! always `< MAX_CPUS`, and for every index a CPU can be brought up with
//! (`< MAX_CPUS`) the value read back is exactly the index written
//! (`identity_roundtrip`), so two initialized CPUs never share an id. The
//! instruction semantics (WRMSR writes EDX:EAX, RDTSCP returns TSC_AUX[31:0]
//! in ECX) are trusted hardware.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// `tlb::MAX_CPUS`, restated so the Verus root needs no other module.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAX_CPUS: usize = 256;
#[cfg(not(verus_keep_ghost))]
const _: () = assert!(MAX_CPUS == crate::tlb::MAX_CPUS);

/// IA32_TSC_AUX.
pub const TSC_AUX_MSR: u32 = 0xC000_0103;
/// CPUID 0x8000_0001 EDX bit: RDTSCP and IA32_TSC_AUX present.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RDTSCP_BIT: u32 = 1 << 27;

/// `(EAX, EDX)` for the `wrmsr` that programs CPU `index`'s identity.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires index < MAX_CPUS,
    ensures r.0 as usize == index, r.1 == 0u32,
))]
pub fn tsc_aux_regs(index: usize) -> (u32, u32) {
    (index as u32, 0)
}

/// CPU index from the TSC_AUX value RDTSCP returned in ECX; never out of
/// range even if TSC_AUX was clobbered. Out-of-range values can alias
/// the last CPU slot, but cannot select any lower slot (including CPU 0).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r < MAX_CPUS,
        (aux as usize) < MAX_CPUS ==> r == aux as usize,
        (aux as usize) >= MAX_CPUS ==> r == MAX_CPUS - 1,
        r < MAX_CPUS - 1 ==> aux == r as u32,
))]
pub fn id_from_aux(aux: u32) -> usize {
    let a = aux as usize;
    if a < MAX_CPUS { a } else { MAX_CPUS - 1 }
}

/// Whether CPUID 0x8000_0001 EDX advertises RDTSCP.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == ((edx >> 27u32) & 1u32 == 1u32)
))]
pub fn rdtscp_supported(edx: u32) -> bool {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((edx & (1u32 << 27u32) != 0) == ((edx >> 27u32) & 1u32 == 1u32)) by (bit_vector);
    }
    edx & RDTSCP_BIT != 0
}

/// Write then read back through the production functions (what `init_cpu`
/// followed by `cpu_id` does on one CPU).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires index < MAX_CPUS,
    ensures r == index,
))]
pub fn identity_roundtrip(index: usize) -> usize {
    let (eax, _edx) = tsc_aux_regs(index);
    id_from_aux(eax)
}

#[cfg(verus_keep_ghost)]
verus! {

/// Distinct CPUs read distinct ids.
pub proof fn lemma_identity_injective(a: usize, b: usize)
    requires a < MAX_CPUS, b < MAX_CPUS, a != b,
    ensures (a as u32) != (b as u32),
{
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_clamp() {
        for i in 0..MAX_CPUS {
            assert_eq!(identity_roundtrip(i), i);
        }
        assert_eq!(id_from_aux(u32::MAX), MAX_CPUS - 1);
        assert!(rdtscp_supported(1 << 27));
        assert!(!rdtscp_supported(!(1 << 27)));
    }
}
