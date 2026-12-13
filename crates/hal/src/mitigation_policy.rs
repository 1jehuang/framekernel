//! Pure cross-tenant barrier policy ([`crate::mitigation`] re-exports it).
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/mitigation_policy.rs`).
//!
//! Proved for all CPU capabilities, all tenant ids and every history
//! (unbounded; the Kani harness covered 8 entries):
//! - [`policy`] is exactly the Linux `bugs.c` switch-time rule.
//! - [`switch_actions`] issues nothing for a same-tenant re-entry and the
//!   full policy for any change of party.
//! - `lemma_entry` (inductive step over any entry sequence): modelling each
//!   covered structure (BTB, fill buffers, L1D) as tagged with the last party
//!   whose code ran, no tenant ever starts with another party's residue in a
//!   structure the policy covers.
//! - The `POLICY` atomic encoding round-trips (`from_bits(bits(p)) == p`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// CPU mitigation capabilities read from CPUID / `IA32_ARCH_CAPABILITIES`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuMitigationCaps {
    pub ibpb: bool,
    pub md_clear: bool,
    pub pcid: bool,
    /// CPUID.7.EDX[28]: `IA32_FLUSH_CMD` exists.
    pub l1d_flush: bool,
    /// Raw `IA32_ARCH_CAPABILITIES` (0 when CPUID.7.EDX[29] is clear: the
    /// CPU claims no immunities, so every supported barrier is needed).
    pub arch_caps: u64,
}

/// `IA32_ARCH_CAPABILITIES` bits (Intel SDM vol. 4, table 2-2).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ARCH_CAP_RDCL_NO: u64 = 1 << 0;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ARCH_CAP_MDS_NO: u64 = 1 << 5;
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ARCH_CAP_TAA_NO: u64 = 1 << 8;

/// Barriers a cross-tenant switch issues on this CPU.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwitchPolicy {
    pub ibpb: bool,
    pub verw: bool,
    pub l1d: bool,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl SwitchPolicy {
    /// Packed form stored in the `POLICY` atomic.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r < 8,
            (r & 1 != 0) == self.ibpb, (r & 2 != 0) == self.verw, (r & 4 != 0) == self.l1d,
    ))]
    pub(crate) const fn bits(self) -> u8 {
        let r = self.ibpb as u8 | (self.verw as u8) << 1 | (self.l1d as u8) << 2;
        #[cfg(verus_keep_ghost)]
        proof! {
            let (a, b, c) = (self.ibpb as u8, self.verw as u8, self.l1d as u8);
            assert(r < 8 && ((r & 1 != 0) == (a == 1)) && ((r & 2 != 0) == (b == 1))
                && ((r & 4 != 0) == (c == 1))) by (bit_vector)
                requires a <= 1, b <= 1, c <= 1, r == a | (b << 1) | (c << 2);
        }
        r
    }

    /// Inverse of [`Self::bits`].
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures r.ibpb == (b & 1 != 0), r.verw == (b & 2 != 0), r.l1d == (b & 4 != 0),
    ))]
    pub(crate) const fn from_bits(b: u8) -> Self {
        Self {
            ibpb: b & 1 != 0,
            verw: b & 2 != 0,
            l1d: b & 4 != 0,
        }
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Linux `bugs.c` switch-time policy, as a spec.
pub open spec fn policy_spec(caps: CpuMitigationCaps) -> SwitchPolicy {
    SwitchPolicy {
        ibpb: caps.ibpb,
        verw: caps.md_clear && !(caps.arch_caps & ARCH_CAP_MDS_NO != 0 && caps.arch_caps & ARCH_CAP_TAA_NO != 0),
        l1d: caps.l1d_flush && caps.arch_caps & ARCH_CAP_RDCL_NO == 0,
    }
}

/// Residue owner of (BTB, buffers, L1D) after `next` has entered.
pub open spec fn after(res: (u64, u64, u64), next: u64, a: SwitchPolicy) -> (u64, u64, u64) {
    (
        if a.ibpb { next } else { res.0 },
        if a.verw { next } else { res.1 },
        if a.l1d { next } else { res.2 },
    )
}

/// Run a sequence of tenant entries on one CPU from (`on_cpu`, `res`); every
/// structure absorbs the entering tenant's state once it runs.
pub open spec fn covered_clean(p: SwitchPolicy, res: (u64, u64, u64), next: u64) -> bool {
    (p.ibpb ==> res.0 == next) && (p.verw ==> res.1 == next) && (p.l1d ==> res.2 == next)
}

/// Invariant between entries: every structure holds only the residue of the
/// party currently on the CPU.
pub open spec fn inv(on_cpu: u64, res: (u64, u64, u64)) -> bool {
    res.0 == on_cpu && res.1 == on_cpu && res.2 == on_cpu
}

/// Barriers `switch_actions` chooses (spec mirror, proved equal below).
pub open spec fn actions(prev: u64, next: u64, p: SwitchPolicy) -> SwitchPolicy {
    if next == prev { SwitchPolicy { ibpb: false, verw: false, l1d: false } } else { p }
}

/// One entry: from the between-entries invariant (every structure holds only
/// the residue of the party on the CPU), after the barriers chosen for
/// `prev -> next`, every covered structure holds only `next`'s residue, and
/// once `next` runs the invariant holds again for `next`. So by induction
/// over any entry sequence (the invariant holds at boot for `NO_TENANT`), no
/// tenant ever starts with another party's residue in a covered structure.
pub proof fn lemma_entry(p: SwitchPolicy, prev: u64, res: (u64, u64, u64), next: u64)
    requires inv(prev, res),
    ensures
        covered_clean(p, after(res, next, actions(prev, next, p)), next),
        inv(next, (next, next, next)),
{
}

/// On a party change even mixed prior residue is safe for each supported,
/// non-immune structure. Use raw architectural masks independently of the
/// policy constants so a misindexed immunity bit cannot silently waive a fence.
pub proof fn lemma_cross_tenant_raw_caps(
    caps: CpuMitigationCaps, prev: u64, next: u64, res: (u64, u64, u64),
)
    requires prev != next,
    ensures
        caps.ibpb ==> after(res, next, actions(prev, next, policy_spec(caps))).0 == next,
        caps.md_clear && (caps.arch_caps & 0x120u64) != 0x120u64 ==>
            after(res, next, actions(prev, next, policy_spec(caps))).1 == next,
        caps.l1d_flush && (caps.arch_caps & 1u64) == 0 ==>
            after(res, next, actions(prev, next, policy_spec(caps))).2 == next,
{
    let raw = caps.arch_caps;
    assert(ARCH_CAP_RDCL_NO == 1u64) by (bit_vector);
    assert((raw & 0x120u64) != 0x120u64 ==>
        (raw & ARCH_CAP_MDS_NO) == 0 || (raw & ARCH_CAP_TAA_NO) == 0) by (bit_vector);
}

/// Same-tenant re-entry never pays for a barrier.
pub proof fn lemma_same_tenant_free(p: SwitchPolicy, t: u64)
    ensures actions(t, t, p) == (SwitchPolicy { ibpb: false, verw: false, l1d: false }),
{
}

} // verus!

/// Which barriers `caps` calls for (Linux `bugs.c` policy, switch-time only):
/// IBPB whenever supported (no `*_NO` bit covers cross-address-space BTB
/// reuse); VERW when `MD_CLEAR` exists unless the part is both `MDS_NO` and
/// `TAA_NO`; L1D flush when supported unless `RDCL_NO` (not L1TF-affected).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == policy_spec(caps)))]
pub const fn policy(caps: CpuMitigationCaps) -> SwitchPolicy {
    let immune_mds = caps.arch_caps & ARCH_CAP_MDS_NO != 0 && caps.arch_caps & ARCH_CAP_TAA_NO != 0;
    SwitchPolicy {
        ibpb: caps.ibpb,
        verw: caps.md_clear && !immune_mds,
        l1d: caps.l1d_flush && caps.arch_caps & ARCH_CAP_RDCL_NO == 0,
    }
}

/// The barriers to issue before CPU-local tenant `prev` hands over to `next`
/// (none for the same tenant: its own state is not a secret from itself).
/// `NO_TENANT` is the kernel/control plane, which is a distinct party, so
/// the first tenant after boot is fenced off from the kernel's residue too.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == actions(prev, next, p),
))]
pub const fn switch_actions(prev: u64, next: u64, p: SwitchPolicy) -> SwitchPolicy {
    if prev == next {
        SwitchPolicy {
            ibpb: false,
            verw: false,
            l1d: false,
        }
    } else {
        p
    }
}
