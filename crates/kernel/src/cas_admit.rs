//! The admission decision of `cas::SharedCasCache::intern`, the only place
//! the host-wide CAS page cache decides whether bytes it was handed may be
//! served from (deduplicated onto) an existing blob.
//!
//! `CasDigest` is a fast non-cryptographic digest and collisions are easy to
//! construct (its lanes are bijective per block), so a digest match alone
//! must never alias two contents: that would hand one tenant's bytes to
//! another tenant asking for different bytes. Verus
//! (`crates/kernel/verus/cas_admit.rs`) proves, for all inputs:
//! - `same_bytes` is exact byte-sequence equality;
//! - `admit` dedups (`Hit`) only onto a blob whose bytes equal the request,
//!   refuses a digest collision, and inserts only within `max`;
//! - for ANY digest function (colliding or not) and intern histories of ANY
//!   length, every cached entry keeps the bytes it was first stored with
//!   (shared blobs are immutable), every entry is keyed by its own digest,
//!   only newly stored bytes consume the shared budget,
//!   and every handle `intern` returns holds exactly the requested bytes.
//!   A lookup by digest therefore returns exactly the stored bytes, and dedup
//!   never aliases distinct contents, across tenants or otherwise.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// What `intern` does with a request.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// Same digest and the same bytes: share the existing blob.
    Hit,
    /// Same digest, different bytes: refuse (never alias).
    Collision,
    /// New digest that fits under the cap: store it.
    Insert,
    /// New digest over the cap: refuse.
    Full,
}

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn admit_spec(existing: Option<Seq<u8>>, data: Seq<u8>, total: int, max: int) -> Admit {
    match existing {
        Some(e) => if e == data { Admit::Hit } else { Admit::Collision },
        None => if total + data.len() <= max { Admit::Insert } else { Admit::Full },
    }
}

/// The abstract cache: digest -> stored bytes, plus the byte total.
pub struct Cache {
    pub m: Map<int, Seq<u8>>,
    pub total: int,
}

/// One `intern(data)` against the abstract cache for digest function `dig`:
/// the new cache and the bytes handed back (if any).
pub open spec fn step(dig: spec_fn(Seq<u8>) -> int, c: Cache, max: int, data: Seq<u8>) -> (Cache, Option<Seq<u8>>) {
    let d = dig(data);
    let ex = if c.m.contains_key(d) { Some(c.m[d]) } else { None };
    match admit_spec(ex, data, c.total, max) {
        Admit::Hit => (c, Some(c.m[d])),
        Admit::Insert => (Cache { m: c.m.insert(d, data), total: c.total + data.len() }, Some(data)),
        _ => (c, None),
    }
}

pub open spec fn run(dig: spec_fn(Seq<u8>) -> int, c: Cache, max: int, ops: Seq<Seq<u8>>) -> Cache
    decreases ops.len(),
{
    if ops.len() == 0 { c } else { step(dig, run(dig, c, max, ops.drop_last()), max, ops.last()).0 }
}

/// Every entry is keyed by the digest of its own bytes.
pub open spec fn keyed(dig: spec_fn(Seq<u8>) -> int, c: Cache) -> bool {
    forall|d: int| #[trigger] c.m.contains_key(d) ==> dig(c.m[d]) == d
}

/// `b` extends `a` without changing any stored bytes.
pub open spec fn stable(a: Cache, b: Cache) -> bool {
    forall|d: int| #[trigger] a.m.contains_key(d) ==> b.m.contains_key(d) && b.m[d] == a.m[d]
}

/// A tenant cannot drain the shared budget by replaying hits or rejected
/// requests. Conversely, each new entry consumes its full byte length.
pub proof fn lemma_exact_charge(dig: spec_fn(Seq<u8>) -> int, c: Cache, max: int, data: Seq<u8>)
    ensures ({
        let next = step(dig, c, max, data).0;
        if !c.m.contains_key(dig(data)) && c.total + data.len() <= max {
            next.total == c.total + data.len() && next.m == c.m.insert(dig(data), data)
        } else {
            next == c
        }
    }),
{
}

/// One step: a returned handle is exactly the request, keys stay digests of
/// their bytes, stored bytes never change, the total stays within `max`.
pub proof fn lemma_step(dig: spec_fn(Seq<u8>) -> int, c: Cache, max: int, data: Seq<u8>)
    requires keyed(dig, c), c.total <= max,
    ensures
        keyed(dig, step(dig, c, max, data).0),
        stable(c, step(dig, c, max, data).0),
        step(dig, c, max, data).0.total <= max,
        step(dig, c, max, data).1 matches Some(b) ==> b == data,
{
}

/// Any history of any length, any digest function (collisions included).
pub proof fn lemma_history(dig: spec_fn(Seq<u8>) -> int, c: Cache, max: int, ops: Seq<Seq<u8>>)
    requires keyed(dig, c), c.total <= max,
    ensures
        keyed(dig, run(dig, c, max, ops)),
        stable(c, run(dig, c, max, ops)),
        run(dig, c, max, ops).total <= max,
        ops.len() > 0 ==> (step(dig, run(dig, c, max, ops.drop_last()), max, ops.last()).1
            matches Some(b) ==> b == ops.last()),
    decreases ops.len(),
{
    if ops.len() > 0 {
        let p = ops.drop_last();
        lemma_history(dig, c, max, p);
        let r = run(dig, c, max, p);
        lemma_step(dig, r, max, ops.last());
        assert(stable(c, run(dig, c, max, ops))) by {
            assert forall|d: int| #[trigger] c.m.contains_key(d) implies
                run(dig, c, max, ops).m.contains_key(d) && run(dig, c, max, ops).m[d] == c.m[d] by {
                assert(r.m.contains_key(d));
            }
        }
    }
}

} // verus!

/// Exact byte equality (no early-out on length alone hides a mismatch).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (a@ == b@),
))]
pub fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            a.len() == b.len(),
            i <= a.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    ))]
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(a@ =~= b@);
    }
    true
}

/// Decide what `intern(data)` does given the blob already cached under
/// `data`'s digest (if any) and the cache's byte total and cap.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == admit_spec(
        match existing { Some(e) => Some(e@), None => None },
        data@, total as int, max as int),
))]
pub fn admit(existing: Option<&[u8]>, data: &[u8], total: usize, max: usize) -> Admit {
    match existing {
        Some(e) => {
            if same_bytes(e, data) {
                Admit::Hit
            } else {
                Admit::Collision
            }
        }
        None => {
            if total <= max && data.len() <= max - total {
                Admit::Insert
            } else {
                Admit::Full
            }
        }
    }
}
