//! The kinds of `tenant_ledger::TenantLedger` and the order tenant
//! destruction releases them in. Verus-verified in place (crate root
//! `crates/kernel/verus/destroy_plan.rs`):
//! - [`index`] is a bijection between [`Kind`] and `0..KINDS` ([`kind_at`]
//!   is its inverse), so a row `[u32; KINDS]` has exactly one cell per kind;
//! - [`plan`] lists every kind exactly once (`index(plan()[i]) == i` and
//!   `plan()[index(k)] == k`), so
//!   `TenantLedger::destroy`, which commits `Destroy` to each `plan()`
//!   entry, releases every kind and none twice;
//! - [`first_residue`] is `None` iff every cell of a row is zero, and a
//!   `Some(k)` names the earliest nonzero cell in destruction order, so the QEMU teardown
//!   audit (`TenantLedger::residue`) cannot pass a tenant holding any kind.
//!
//! Adding a kind means adding a variant, bumping `KINDS` and extending the
//! three functions; Verus fails until all agree. Which per-tenant resources
//! (tasks, fds, sockets, timers, cgroup, frames, ...) are released by which
//! registry is the source-level completeness lint
//! `scripts/verify-destroy-complete.py`.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(not(verus_keep_ghost))]
pub const KINDS: usize = 2;

#[cfg(verus_keep_ghost)]
verus! {

pub const KINDS: usize = 2;

/// Non-memory resource kinds attributed per tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Entries in mount tables owned by the tenant.
    Mounts = 0,
    /// Frames the tenant's devices may DMA to (IOMMU grants).
    DmaGrants = 1,
}

pub open spec fn idx(k: Kind) -> int {
    match k {
        Kind::Mounts => 0,
        Kind::DmaGrants => 1,
    }
}

} // verus!

#[cfg(not(verus_keep_ghost))]
/// Non-memory resource kinds attributed per tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Entries in mount tables owned by the tenant.
    Mounts = 0,
    /// Frames the tenant's devices may DMA to (IOMMU grants).
    DmaGrants = 1,
}

/// The row cell of `k`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == idx(k),
        r < KINDS,
))]
pub fn index(k: Kind) -> usize {
    match k {
        Kind::Mounts => 0,
        Kind::DmaGrants => 1,
    }
}

/// The kind of row cell `i` (`None` past the last kind).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_some() <==> i < KINDS,
        r matches Some(k) ==> idx(k) == i,
))]
pub fn kind_at(i: usize) -> Option<Kind> {
    match i {
        0 => Some(Kind::Mounts),
        1 => Some(Kind::DmaGrants),
        _ => None,
    }
}

/// Destruction order: every kind exactly once.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        forall|i: int| 0 <= i < KINDS ==> idx(#[trigger] r[i]) == i,
        forall|k: Kind| #[trigger] r[idx(k)] == k,
))]
pub fn plan() -> [Kind; KINDS] {
    [Kind::Mounts, Kind::DmaGrants]
}

/// First kind a tenant still holds (`None`: the row is clean).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.is_none() <==> forall|j: int| 0 <= j < KINDS ==> #[trigger] row[j] == 0,
        r matches Some(k) ==> row[idx(k)] != 0,
        r matches Some(k) ==> (forall|j: int| 0 <= j < idx(k) ==> #[trigger] row[j] == 0),
))]
pub fn first_residue(row: &[u32; KINDS]) -> Option<Kind> {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= KINDS,
            forall|j: int| 0 <= j < i ==> #[trigger] row[j] == 0,
        decreases KINDS - i,
    ))]
    while i < KINDS {
        if row[i] != 0 {
            return kind_at(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_covers_every_kind_once() {
        let p = plan();
        for (i, k) in p.iter().enumerate() {
            assert_eq!(index(*k), i);
            assert_eq!(kind_at(i), Some(*k));
        }
        assert_eq!(kind_at(KINDS), None);
        assert_eq!(first_residue(&[0; KINDS]), None);
        assert_eq!(first_residue(&[0, 3]), Some(Kind::DmaGrants));
        assert_eq!(first_residue(&[1, 0]), Some(Kind::Mounts));
        assert_eq!(first_residue(&[1, 3]), Some(Kind::Mounts));
    }
}
