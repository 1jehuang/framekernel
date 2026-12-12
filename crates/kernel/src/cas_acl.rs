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
//! - a private insert changes neither a different caller's probe slots
//!   nor its charge pool, including for public-only callers;
//! - `visible(Tenant(u), t)` only when `u == t`;
//! - noninterference (`lemma_noninterference`): two caches that agree on
//!   the slots visible to `t` agree on everything `t` probes, so every
//!   outcome `t` sees is the same whatever other tenants stored.
//!
//! - `pool`: an insert is charged to its own slot's byte pool, so `Full`
//!   for `t` depends only on the public pool and `t`'s own budget, never
//!   on how many bytes other tenants hold.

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
        r == home_spec(owner),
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
        r.1 == home_spec(who),
        match who { None => r.1 == Slot::Public, Some(t) => r.1 == Slot::Tenant(t) },
        forall|t: u64| who == Some(t) ==> visible_spec(r.0, t) && visible_spec(r.1, t),
))]
pub fn probe(who: Option<u64>) -> (Slot, Slot) {
    (Slot::Public, home(who))
}

/// The byte pool an insert into slot `s` is charged to: the slot's own
/// (public content to the reserved public pool, tenant t's private content
/// to t's budget), so `Full` for t depends only on t-visible pools.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == pool_spec(s),
        forall|t: u64| visible_spec(s, t) ==> visible_spec(r, t),
))]
pub fn pool(s: Slot) -> Slot {
    match s {
        Slot::Public => Slot::Public,
        Slot::Tenant(u) => Slot::Tenant(u), // pool
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Write-side isolation: even if a private insert changes both the blob
/// and its byte accounting, neither location is probed or charged by a
/// different caller. None is a public-only caller, not tenant zero.
pub proof fn lemma_private_write_disjoint(writer: u64, reader: Option<u64>)
    requires reader != Some(writer),
    ensures
        home_spec(Some(writer)) != Slot::Public,
        home_spec(Some(writer)) != home_spec(reader),
        pool_spec(home_spec(Some(writer))) != pool_spec(home_spec(reader)),
{
}

/// Noninterference: caches `a`, `b` (per slot: the blob under one digest
/// and that slot's pool usage and budget) that agree on every slot visible
/// to `t` agree on both slots `t` probes and on the pool its insert is
/// charged to, so every intern/lookup outcome `t` sees (Hit, Insert,
/// Collision, Full, the handle) is the same: other tenants' private blobs
/// and byte usage are unobservable.
pub proof fn lemma_noninterference<V>(a: spec_fn(Slot) -> V, b: spec_fn(Slot) -> V, t: u64)
    requires forall|s: Slot| visible_spec(s, t) ==> a(s) == b(s),
    ensures
        a(Slot::Public) == b(Slot::Public),
        a(Slot::Tenant(t)) == b(Slot::Tenant(t)),
        forall|who: Option<u64>| who == Some(t) || who == None::<u64> ==>
            a(pool_spec(home_spec(who))) == b(pool_spec(home_spec(who))),
{
    assert(visible_spec(Slot::Public, t));
    assert(visible_spec(Slot::Tenant(t), t));
}

/// Each slot is charged to its own pool.
pub open spec fn pool_spec(s: Slot) -> Slot {
    s
}

pub open spec fn home_spec(owner: Option<u64>) -> Slot {
    match owner { None => Slot::Public, Some(t) => Slot::Tenant(t) }
}

/// A tenant never sees another tenant's slot.
pub proof fn lemma_private_isolated(u: u64, t: u64)
    requires u != t,
    ensures !visible_spec(Slot::Tenant(u), t),
{
}

} // verus!
