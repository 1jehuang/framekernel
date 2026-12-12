//! Mount-time admission of tenant roots (C2 of `RustIsolation.noninterference`,
//! docs/LEAN-RUST-LINK.md "Composed tenant isolation").
//!
//! When several tenants' workspaces are carved out of one backing tree, each
//! tenant's root must be a subtree that no other tenant can reach: no root is
//! `/`, and no root is a component prefix (`mount_path::under_spec`) of
//! another. [`TenantRoots::admit`] is the only way a root enters the
//! registry, and it refuses (`EINVAL` / `EBUSY`) any root that would break
//! that, so the configuration obligation C2 becomes a checked mount-time
//! invariant ([`TenantRoots::wf`]).
//!
//! Verus (`crates/kernel/verus/tenant_roots.rs`) proves for registries and
//! paths of ANY size: `admit` and `release` preserve `wf`, a successful
//! `admit` appends exactly `(tenant, root)`, and a refusal leaves the
//! registry unchanged. The Lean extractor (`scripts/isolation_ops_lean.py`)
//! translates the body of `admit` into `RustIsolationGen.admitRoot`, and
//! `RustIsolation.roots_disjoint_of_admitted` derives C2 from it.

extern crate alloc;

use alloc::vec::Vec;

#[cfg(verus_keep_ghost)]
use crate::mount_path::under_spec;
use crate::mount_path::{is_normalized_bytes, is_under_bytes};
#[cfg(verus_keep_ghost)]
use crate::pathwalk::contained;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Linux `EINVAL`: the root is not a normalized absolute path, or it is `/`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EINVAL: i64 = 22;
/// Linux `EBUSY`: the tenant already has a root, or the root overlaps
/// (is under, or covers) another tenant's root.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const EBUSY: i64 = 16;

#[cfg(verus_keep_ghost)]
verus! {

/// Two roots are disjoint subtrees.
pub open spec fn sib(a: Seq<u8>, b: Seq<u8>) -> bool {
    !under_spec(a, b) && !under_spec(b, a)
}

/// An admissible root: normalized, absolute and not `/`.
pub open spec fn root_ok(r: Seq<u8>) -> bool {
    contained(r) && r.len() > 1
}

/// The registry invariant on its two parallel sequences.
pub open spec fn wf_parts(ts: Seq<u64>, rs: Seq<Vec<u8>>) -> bool {
    &&& ts.len() == rs.len()
    &&& forall|i: int| 0 <= i < rs.len() ==> root_ok(#[trigger] rs[i]@)
    &&& forall|i: int, j: int| #![trigger rs[i], rs[j]] #![trigger ts[i], ts[j]] 0 <= i < rs.len() && 0 <= j < rs.len() && i != j
            ==> ts[i] != ts[j] && sib(rs[i]@, rs[j]@)
}

/// Appending a root that is admissible and disjoint from every entry.
pub proof fn lemma_push(ts: Seq<u64>, rs: Seq<Vec<u8>>, t: u64, r: Vec<u8>)
    requires
        wf_parts(ts, rs), root_ok(r@),
        forall|k: int| #![trigger rs[k]] #![trigger ts[k]] 0 <= k < rs.len() ==> ts[k] != t && sib(rs[k]@, r@),
    ensures wf_parts(ts.push(t), rs.push(r)),
{
    let (ts2, rs2) = (ts.push(t), rs.push(r));
    assert forall|i: int| 0 <= i < rs2.len() implies root_ok(#[trigger] rs2[i]@) by {
        if i < rs.len() { assert(rs2[i] == rs[i]); }
    }
    assert forall|i: int, j: int| 0 <= i < rs2.len() && 0 <= j < rs2.len() && i != j
        implies ts2[i] != ts2[j] && sib(rs2[i]@, rs2[j]@) by {
        if i < rs.len() { assert(rs2[i] == rs[i] && ts2[i] == ts[i]); }
        if j < rs.len() { assert(rs2[j] == rs[j] && ts2[j] == ts[j]); }
        if i < rs.len() && j < rs.len() { assert(sib(rs[i]@, rs[j]@)); assert(ts[i] != ts[j]); }
        if i == rs.len() { assert(sib(rs[j]@, r@)); assert(ts[j] != t); }
        if j == rs.len() { assert(sib(rs[i]@, r@)); assert(ts[i] != t); }
    }
}

/// Removing entry `x` keeps the invariant, and a tenant present only at `x`
/// is gone.
pub proof fn lemma_remove(ts: Seq<u64>, rs: Seq<Vec<u8>>, x: int)
    requires wf_parts(ts, rs), 0 <= x < rs.len(),
    ensures
        wf_parts(ts.remove(x), rs.remove(x)),
        forall|k: int| 0 <= k < ts.remove(x).len() ==> ts.remove(x)[k] != ts[x],
{
    let (ts2, rs2) = (ts.remove(x), rs.remove(x));
    assert forall|i: int| 0 <= i < rs2.len() implies root_ok(#[trigger] rs2[i]@) by {
        if i < x { assert(rs2[i] == rs[i]); } else { assert(rs2[i] == rs[i + 1]); }
    }
    assert forall|i: int, j: int| 0 <= i < rs2.len() && 0 <= j < rs2.len() && i != j
        implies ts2[i] != ts2[j] && sib(rs2[i]@, rs2[j]@) by {
        let i0 = if i < x { i } else { i + 1 };
        let j0 = if j < x { j } else { j + 1 };
        assert(rs2[i] == rs[i0] && ts2[i] == ts[i0]);
        assert(rs2[j] == rs[j0] && ts2[j] == ts[j0]);
        assert(sib(rs[i0]@, rs[j0]@));
        assert(ts[i0] != ts[j0]);
    }
    assert forall|k: int| 0 <= k < ts2.len() implies ts2[k] != ts[x] by {
        let k0 = if k < x { k } else { k + 1 };
        assert(ts2[k] == ts[k0]);
        assert(0 <= k0 < rs.len() && k0 != x);
        assert(ts[k0] != ts[x]);
    }
}

} // verus!

/// Registry of admitted tenant roots (parallel vectors: `tenants[i]` owns
/// `roots[i]`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct TenantRoots {
    tenants: Vec<u64>,
    roots: Vec<Vec<u8>>,
}

#[cfg(verus_keep_ghost)]
verus! {

impl TenantRoots {
    /// Number of admitted roots.
    pub closed spec fn n(self) -> int { self.roots@.len() as int }
    /// Owner of entry `i`.
    pub closed spec fn tenant(self, i: int) -> u64 { self.tenants@[i] }
    /// Root of entry `i`.
    pub closed spec fn root(self, i: int) -> Seq<u8> { self.roots@[i]@ }

    /// C2 as an invariant: every root is admissible, tenants are distinct and
    /// roots pairwise disjoint subtrees.
    pub closed spec fn wf(self) -> bool {
        wf_parts(self.tenants@, self.roots@)
    }

    /// What `wf` means for users (who cannot see the fields).
    pub proof fn lemma_wf(self)
        requires self.wf(),
        ensures
            forall|i: int| 0 <= i < self.n() ==> root_ok(#[trigger] self.root(i)),
            forall|i: int, j: int| 0 <= i < self.n() && 0 <= j < self.n() && i != j
                ==> self.tenant(i) != self.tenant(j) && sib(self.root(i), self.root(j)),
    {
        assert forall|i: int, j: int| 0 <= i < self.n() && 0 <= j < self.n() && i != j
            implies self.tenant(i) != self.tenant(j) && sib(self.root(i), self.root(j)) by {
            assert(sib(self.roots@[i]@, self.roots@[j]@));
            assert(self.tenants@[i] != self.tenants@[j]);
        }
    }
}

} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl TenantRoots {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.wf()))]
    pub fn new() -> Self {
        TenantRoots {
            tenants: Vec::new(),
            roots: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.tenants.len()
    }

    /// Mount-time admission of `tenant`'s root.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(),
            r is Ok ==> final(self).n() == old(self).n() + 1
                && final(self).tenant(old(self).n()) == tenant && final(self).root(old(self).n()) == root@
                && forall|i: int| 0 <= i < old(self).n()
                    ==> final(self).tenant(i) == old(self).tenant(i) && final(self).root(i) == old(self).root(i),
            r is Err ==> final(self).n() == old(self).n() && forall|i: int| 0 <= i < old(self).n()
                    ==> final(self).tenant(i) == old(self).tenant(i) && final(self).root(i) == old(self).root(i),
            r is Ok <==> root_ok(root@) && forall|i: int| 0 <= i < old(self).n()
                ==> old(self).tenant(i) != tenant && sib(old(self).root(i), root@),
    ))]
    pub fn admit(&mut self, tenant: u64, root: Vec<u8>) -> Result<(), i64> {
        if !is_normalized_bytes(&root) || root.len() <= 1 {
            return Err(-EINVAL);
        }
        let mut i = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.wf(), self.tenants@ == old(self).tenants@, self.roots@ == old(self).roots@,
                i <= self.roots@.len(), root_ok(root@),
                forall|k: int| #![trigger self.roots@[k]] #![trigger self.tenants@[k]] 0 <= k < i
                    ==> self.tenants@[k] != tenant && sib(self.roots@[k]@, root@),
            decreases self.roots@.len() - i,
        ))]
        while i < self.roots.len() {
            let busy = self.tenants[i] == tenant
                || is_under_bytes(&root, &self.roots[i])
                || is_under_bytes(&self.roots[i], &root);
            if busy {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(old(self).tenant(i as int) == self.tenants@[i as int]);
                    assert(old(self).root(i as int) == self.roots@[i as int]@);
                    assert(!(old(self).tenant(i as int) != tenant && sib(old(self).root(i as int), root@)));
                }
                return Err(-EBUSY);
            }
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(self.tenants@[i as int] != tenant);
                assert(!under_spec(root@, self.roots@[i as int]@));
                assert(!under_spec(self.roots@[i as int]@, root@));
                assert(sib(self.roots@[i as int]@, root@));
            }
            i += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_push(self.tenants@, self.roots@, tenant, root);
        }
        self.tenants.push(tenant);
        self.roots.push(root);
        Ok(())
    }

    /// Unmount `tenant`'s root (teardown). Returns whether it had one.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(),
            forall|i: int| 0 <= i < final(self).n() ==> final(self).tenant(i) != tenant,
            // Every other tenant keeps exactly its own root.
            !r ==> final(self).n() == old(self).n() && forall|k: int| #![trigger final(self).tenant(k)] #![trigger final(self).root(k)]
                0 <= k < old(self).n()
                ==> final(self).tenant(k) == old(self).tenant(k) && final(self).root(k) == old(self).root(k),
            r ==> exists|x: int| #![trigger old(self).tenant(x)] 0 <= x < old(self).n() && old(self).tenant(x) == tenant
                && final(self).n() == old(self).n() - 1
                && forall|k: int| #![trigger final(self).tenant(k)] #![trigger final(self).root(k)]
                    0 <= k < final(self).n() ==> {
                    let k0 = if k < x { k } else { k + 1 };
                    final(self).tenant(k) == old(self).tenant(k0) && final(self).root(k) == old(self).root(k0)
                },
    ))]
    pub fn release(&mut self, tenant: u64) -> bool {
        let mut i = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.wf(), i <= self.tenants@.len(),
                self.tenants@ == old(self).tenants@, self.roots@ == old(self).roots@,
                forall|k: int| 0 <= k < i ==> self.tenants@[k] != tenant,
            decreases self.tenants@.len() - i,
        ))]
        while i < self.tenants.len() {
            if self.tenants[i] == tenant {
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_remove(self.tenants@, self.roots@, i as int);
                }
                self.tenants.remove(i);
                self.roots.remove(i);
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(old(self).tenant(i as int) == tenant);
                    assert forall|k: int| #![trigger self.tenant(k)] #![trigger self.root(k)] 0 <= k < self.n() implies ({
                        let k0 = if k < i { k } else { k + 1 };
                        self.tenant(k) == old(self).tenant(k0) && self.root(k) == old(self).root(k0)
                    }) by {}
                }
                return true;
            }
            i += 1;
        }
        false
    }

    /// The root admitted for `tenant`, if any.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.wf(),
        ensures
            r is Some <==> exists|k: int| 0 <= k < self.n() && self.tenant(k) == tenant,
            forall|k: int| 0 <= k < self.n() && self.tenant(k) == tenant
                ==> (r is Some) && r.unwrap()@ == self.root(k),
    ))]
    pub fn root_of(&self, tenant: u64) -> Option<&[u8]> {
        let mut i = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.wf(), i <= self.tenants@.len(),
                forall|k: int| 0 <= k < i ==> self.tenant(k) != tenant,
            decreases self.tenants@.len() - i,
        ))]
        while i < self.tenants.len() {
            if self.tenants[i] == tenant && i < self.roots.len() {
                #[cfg(verus_keep_ghost)]
                proof! {
                    self.lemma_wf();
                    assert(self.tenant(i as int) == tenant);
                }
                return Some(self.roots[i].as_slice());
            }
            i += 1;
        }
        None
    }
}

#[cfg(not(verus_keep_ghost))]
impl Default for TenantRoots {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn admit(r: &mut TenantRoots, t: u64, p: &str) -> Result<(), i64> {
        r.admit(t, p.as_bytes().to_vec())
    }

    #[test]
    fn refuses_root_slash_unnormalized_and_overlaps() {
        let mut r = TenantRoots::new();
        assert_eq!(admit(&mut r, 1, "/"), Err(-EINVAL));
        assert_eq!(admit(&mut r, 1, "rel"), Err(-EINVAL));
        assert_eq!(admit(&mut r, 1, "/a/../b"), Err(-EINVAL));
        assert_eq!(admit(&mut r, 1, "/a/"), Err(-EINVAL));
        assert_eq!(admit(&mut r, 1, "/t/a"), Ok(()));
        // Same tenant twice, nested either way, or equal: EBUSY, unchanged.
        assert_eq!(admit(&mut r, 1, "/t/z"), Err(-EBUSY));
        assert_eq!(admit(&mut r, 2, "/t/a/b"), Err(-EBUSY));
        assert_eq!(admit(&mut r, 2, "/t"), Err(-EBUSY));
        assert_eq!(admit(&mut r, 2, "/t/a"), Err(-EBUSY));
        assert_eq!(r.len(), 1);
        // A sibling sharing a name prefix is disjoint.
        assert_eq!(admit(&mut r, 2, "/t/ab"), Ok(()));
        assert_eq!(r.root_of(2), Some(&b"/t/ab"[..]));
        assert!(r.release(1));
        assert!(!r.release(1));
        assert_eq!(admit(&mut r, 3, "/t/a/b"), Ok(()));
        assert_eq!(r.len(), 2);
    }
}
