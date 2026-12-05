//! Where `cas::SharedCasCache` keeps a blob and who may see it,
//! Verus-verified in place (crate root `crates/kernel/verus/cas_acl.rs`).
//!
//! Blobs live in slots: `Public` (toolchains, base layers, published
//! content: shared by everyone) or `Tenant(t)` (one tenant's private
//! content). Private content is deduplicated only within its own tenant,
//! never across tenants, so nothing a tenant can observe about an intern or
//! a lookup (hit vs insert, `Collision`, the handle returned) depends on
//! another tenant's private blobs. The old design shared one physical copy
//! of identical private bytes across tenants: the second interner learned
//! from hit vs miss (and from `Full` near the budget) that someone else held
//! that exact file, and a tenant could plant a colliding digest that
//! refused every other tenant's intern of the real bytes.
//!
//! Verus proves, for all inputs:
//! - every slot an intern or lookup by tenant `t` probes (`probe`) is
//!   `Public` or `Tenant(t)`, both `visible` to `t`;
//! - `visible(Tenant(u), t)` only when `u == t`;
//! - noninterference (`lemma_noninterference`): two caches that agree on
//!   the slots visible to `t` agree on everything `t` probes, so every
//!   outcome `t` sees is the same whatever other tenants stored.
//!
//! Residual channel (not content): `Full` depends on the host-wide byte
//! budget, i.e. on other tenants' total private bytes, never on which bytes.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Storage slot of a blob.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Slot {
    Public,
    Tenant(u64),
}

/// May tenant `t` see a blob in slot `s`?
pub open spec fn visible_spec(s: Slot, t: u64) -> bool {
    match s {
        Slot::Public => true,
        Slot::Tenant(u) => u == t,
    }
}

} // verus!

/// Storage slot of a blob.
#[cfg(not(verus_keep_ghost))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Slot {
    Public,
    Tenant(u64),
}

/// The slot a new blob interned by `owner` (`None`: public) goes to.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match owner { None => r == Slot::Public, Some(t) => r == Slot::Tenant(t) },
))]
pub fn home(owner: Option<u64>) -> Slot {
    match owner {
        None => Slot::Public,
        Some(t) => Slot::Tenant(t),
    }
}

/// May tenant `t` see a blob in slot `s`?
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == visible_spec(s, t),
))]
pub fn visible(s: Slot, t: u64) -> bool {
    match s {
        Slot::Public => true,
        Slot::Tenant(u) => u == t, // exec
    }
}

/// The slots an intern or lookup by `who` (`None`: public) probes, in
/// order: the public copy first, then `who`'s own.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 == Slot::Public,
        match who { None => r.1 == Slot::Public, Some(t) => r.1 == Slot::Tenant(t) },
        forall|t: u64| who == Some(t) ==> visible_spec(r.0, t) && visible_spec(r.1, t),
))]
pub fn probe(who: Option<u64>) -> (Slot, Slot) {
    (Slot::Public, home(who))
}

#[cfg(verus_keep_ghost)]
verus! {

/// Noninterference: caches `a`, `b` (slot contents for one digest) that
/// agree on every slot visible to `t` agree on both slots `t` probes, so
/// every intern/lookup outcome `t` sees (a function of the probed slots and
/// its own input) is the same: other tenants' private blobs are
/// unobservable.
pub proof fn lemma_noninterference<V>(a: spec_fn(Slot) -> V, b: spec_fn(Slot) -> V, t: u64)
    requires forall|s: Slot| visible_spec(s, t) ==> a(s) == b(s),
    ensures
        a(Slot::Public) == b(Slot::Public),
        a(Slot::Tenant(t)) == b(Slot::Tenant(t)),
{
    assert(visible_spec(Slot::Public, t));
    assert(visible_spec(Slot::Tenant(t), t));
}

/// A tenant never sees another tenant's slot.
pub proof fn lemma_private_isolated(u: u64, t: u64)
    requires u != t,
    ensures !visible_spec(Slot::Tenant(u), t),
{
}

} // verus!
