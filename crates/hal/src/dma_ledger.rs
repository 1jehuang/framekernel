//! Exclusive DMA frame ownership ledger ([`DmaLedger`]): frame number ->
//! IOMMU domain, the source of truth for which frames a device may reach.
//!
//! This exact file is compiled by rustc into `hal` (re-exported by
//! [`crate::iommu`]) and verified by Verus (`scripts/verify-verus.sh`, crate
//! root `crates/hal/verus/dma_ledger.rs`). Specs are attached with
//! `cfg_attr(verus_keep_ghost, ...)`; a normal build sees plain Rust.
//!
//! Proved for any capacity `N` and any history (IO-2/IO-3, refinement of
//! `iommu_spec::{map, unmap}` ownership):
//! - the ledger is a function: each frame has at most one owning domain
//!   (entries strictly sorted, so no duplicates);
//! - [`DmaLedger::grant`] never takes a frame from another domain
//!   (including [`DID_IOMMU`] page-table frames): on `Conflict`/`Full`
//!   nothing changes, on `Ok` exactly `pfn -> did` is added and every other
//!   frame's owner is unchanged;
//! - [`DmaLedger::revoke`] removes the grant only if `did` owns it, and then
//!   the frame has no owner while every other frame's owner is unchanged;
//! - [`DmaLedger::owner`] returns exactly the ledger's owner.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Domain id reserved for IOMMU-internal structures (root/context/page tables).
pub const DID_IOMMU: u16 = 0;

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaError {
    /// Frame already owned by another domain (or by IOMMU structures).
    Conflict,
    /// Ledger capacity exhausted.
    Full,
    /// IOVA beyond the domain's address width or misaligned.
    BadAddress,
    /// Page-table frame allocation failed.
    NoMemory,
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl DmaError {
    pub const fn as_str(self) -> &'static str {
        match self {
            DmaError::Conflict => "IOMMU: frame owned by another DMA domain",
            DmaError::Full => "IOMMU: DMA ledger full",
            DmaError::BadAddress => "IOMMU: DMA address outside domain width",
            DmaError::NoMemory => "IOMMU: OOM allocating page table",
        }
    }
}

/// Exclusive frame-number -> domain ownership ledger, sorted by frame number
/// so ownership lookups are O(log n) binary searches.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct DmaLedger<const N: usize> {
    pfn: [u64; N],
    did: [u16; N],
    len: usize,
}

#[cfg(verus_keep_ghost)]
verus! {

impl<const N: usize> DmaLedger<N> {
    /// Number of granted frames.
    pub closed spec fn spec_len(&self) -> int {
        self.len as int
    }

    /// Representation invariant: `len <= N`, entries strictly sorted.
    pub closed spec fn wf(&self) -> bool {
        &&& self.len <= N
        &&& forall|i: int, j: int| 0 <= i < j < self.len ==> self.pfn@[i] < self.pfn@[j]
    }

    /// `d` owns `p` in the ledger.
    pub closed spec fn owns(&self, p: u64, d: u16) -> bool {
        exists|i: int| 0 <= i < self.len && self.pfn@[i] == p && self.did@[i] == d
    }

    /// Some domain owns `p`.
    pub closed spec fn tracked_pfn(&self, p: u64) -> bool {
        exists|i: int| 0 <= i < self.len && self.pfn@[i] == p
    }

    /// Every frame other than `p` keeps exactly its owner.
    pub closed spec fn same_except(&self, other: &Self, p: u64) -> bool {
        forall|q: u64, d: u16| q != p ==> (self.owns(q, d) <==> other.owns(q, d))
    }
}

} // verus!

#[cfg(verus_keep_ghost)]
verus! {
/// Exclusivity: in a well-formed ledger a frame has at most one owner.
pub proof fn lemma_exclusive<const N: usize>(l: &DmaLedger<N>, p: u64, d1: u16, d2: u16)
    requires l.wf(), l.owns(p, d1), l.owns(p, d2),
    ensures d1 == d2,
{
    let i = choose|i: int| 0 <= i < l.len && l.pfn@[i] == p && l.did@[i] == d1;
    let j = choose|j: int| 0 <= j < l.len && l.pfn@[j] == p && l.did@[j] == d2;
    if i < j { assert(l.pfn@[i] < l.pfn@[j]); } else if j < i { assert(l.pfn@[j] < l.pfn@[i]); }
}
} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<const N: usize> Default for DmaLedger<N> {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.wf(), r.spec_len() == 0))]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<const N: usize> DmaLedger<N> {
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.wf(), r.spec_len() == 0))]
    pub const fn new() -> Self {
        Self {
            pfn: [0; N],
            did: [0; N],
            len: 0,
        }
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.spec_len()))]
    pub fn len(&self) -> usize {
        self.len
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (self.spec_len() == 0)))]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `Ok(i)`: `pfn` is at `i`. `Err(i)`: insertion point keeping order.
    /// Binary search over the sorted prefix.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.wf(),
        ensures
            match r {
                Ok(i) => i < self.len && self.pfn@[i as int] == pfn,
                Err(i) => i <= self.len
                    && (forall|k: int| 0 <= k < i ==> self.pfn@[k] < pfn)
                    && (forall|k: int| i <= k < self.len ==> self.pfn@[k] > pfn),
            },
    ))]
    fn search(&self, pfn: u64) -> Result<usize, usize> {
        let mut lo = 0usize;
        let mut hi = self.len;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.wf(),
                lo <= hi <= self.len,
                forall|k: int| 0 <= k < lo ==> self.pfn@[k] < pfn,
                forall|k: int| hi <= k < self.len ==> self.pfn@[k] > pfn,
            decreases hi - lo,
        ))]
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let v = self.pfn[mid];
            if v == pfn {
                return Ok(mid);
            } else if v < pfn {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        Err(lo)
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.wf(),
        ensures
            match r {
                Some(d) => self.owns(pfn, d),
                None => !self.tracked_pfn(pfn),
            },
    ))]
    pub fn owner(&self, pfn: u64) -> Option<u16> {
        match self.search(pfn) {
            Ok(i) => Some(self.did[i]),
            Err(_) => None,
        }
    }

    /// Grant `pfn` to `did`. Idempotent for the same domain; fails if any
    /// other domain (including [`DID_IOMMU`]) owns it.
    /// A same-domain retry succeeds without changing any slot, even at capacity.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(),
            old(self).owns(pfn, did) ==> r == Ok::<(), DmaError>(())
                && *final(self) == *old(self),
            r == Ok::<(), DmaError>(()) ==> final(self).owns(pfn, did)
                && final(self).same_except(old(self), pfn),
            r == Ok::<(), DmaError>(()) ==> forall|d: u16| final(self).owns(pfn, d) ==> d == did,
            r != Ok::<(), DmaError>(()) ==> *final(self) == *old(self),
            r == Err::<(), DmaError>(DmaError::Conflict) ==>
                exists|d: u16| d != did && old(self).owns(pfn, d),
            r == Err::<(), DmaError>(DmaError::Full) ==> old(self).spec_len() == N,
            r == Err::<(), DmaError>(DmaError::Full) || r == Err::<(), DmaError>(DmaError::Conflict)
                || r == Ok::<(), DmaError>(()),
            (exists|d: u16| d != did && old(self).owns(pfn, d)) ==>
                r == Err::<(), DmaError>(DmaError::Conflict),
    ))]
    pub fn grant(&mut self, did: u16, pfn: u64) -> Result<(), DmaError> {
        match self.search(pfn) {
            Ok(i) => {
                if self.did[i] == did {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        assert(self.owns(pfn, did));
                        assert forall|d: u16| self.owns(pfn, d) implies d == did by {
                            lemma_exclusive(self, pfn, d, did);
                        }
                    }
                    Ok(())
                } else {
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        let d0 = self.did@[i as int];
                        assert(self.owns(pfn, d0));
                        assert forall|d: u16| d != did && self.owns(pfn, d) implies true by {}
                        assert(!(exists|d: u16| d == did && self.owns(pfn, d))) by {
                            if exists|d: u16| d == did && self.owns(pfn, d) {
                                lemma_exclusive(self, pfn, d0, did);
                            }
                        }
                    }
                    Err(DmaError::Conflict)
                }
            }
            Err(i) => {
                if self.len == N {
                    return Err(DmaError::Full);
                }
                #[cfg(verus_keep_ghost)]
                let old_pfn = self.pfn;
                #[cfg(verus_keep_ghost)]
                let old_did = self.did;
                // Element-wise shift (not copy_within): same semantics, but the
                // verifier sees a bounded loop instead of a symbolic-length memmove.
                let mut k = self.len;
                #[cfg_attr(verus_keep_ghost, verus_spec(
                    invariant
                        i <= k <= self.len < N,
                        self.len == old(self).len,
                        self.pfn@.len() == N, self.did@.len() == N,
                        old_pfn@ == old(self).pfn@, old_did@ == old(self).did@,
                        forall|m: int| 0 <= m <= k && m < N ==> self.pfn@[m] == old_pfn@[m] && self.did@[m] == old_did@[m],
                        forall|m: int| k < m <= self.len ==> self.pfn@[m] == old_pfn@[m - 1] && self.did@[m] == old_did@[m - 1],
                    decreases k,
                ))]
                while k > i {
                    self.pfn[k] = self.pfn[k - 1];
                    self.did[k] = self.did[k - 1];
                    k -= 1;
                }
                self.pfn[i] = pfn;
                self.did[i] = did;
                self.len += 1;
                #[cfg(verus_keep_ghost)]
                proof! {
                    let o = old(self);
                    assert forall|a: int, b: int| 0 <= a < b < self.len implies self.pfn@[a] < self.pfn@[b] by {
                        if b < i { assert(o.pfn@[a] < o.pfn@[b]); }
                        else if a > i as int { assert(o.pfn@[a - 1] < o.pfn@[b - 1]); }
                        else if a == i as int { assert(o.pfn@[b - 1] > pfn); }
                        else if b == i as int { assert(o.pfn@[a] < pfn); }
                        else { assert(o.pfn@[a] < pfn); assert(o.pfn@[b - 1] > pfn); }
                    }
                    assert(self.owns(pfn, did)) by { assert(self.pfn@[i as int] == pfn); }
                    assert forall|q: u64, d: u16| q != pfn implies (self.owns(q, d) <==> o.owns(q, d)) by {
                        if self.owns(q, d) {
                            let m = choose|m: int| 0 <= m < self.len && self.pfn@[m] == q && self.did@[m] == d;
                            if m < i { assert(o.pfn@[m] == q && o.did@[m] == d); }
                            else { assert(m != i); assert(o.pfn@[m - 1] == q && o.did@[m - 1] == d); }
                        }
                        if o.owns(q, d) {
                            let m = choose|m: int| 0 <= m < o.len && o.pfn@[m] == q && o.did@[m] == d;
                            if m < i { assert(self.pfn@[m] == q && self.did@[m] == d); }
                            else { assert(self.pfn@[m + 1] == q && self.did@[m + 1] == d); }
                        }
                    }
                    assert forall|d: u16| self.owns(pfn, d) implies d == did by {
                        lemma_exclusive(self, pfn, d, did);
                    }
                    assert(!(exists|d: u16| d != did && o.owns(pfn, d))) by {
                        if exists|d: u16| d != did && o.owns(pfn, d) {
                            let d = choose|d: u16| d != did && o.owns(pfn, d);
                            let m = choose|m: int| 0 <= m < o.len && o.pfn@[m] == pfn && o.did@[m] == d;
                            if m < i { assert(o.pfn@[m] < pfn); } else { assert(o.pfn@[m] > pfn); }
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Revoke `pfn` from `did`; returns whether it was owned by `did`.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).wf(),
        ensures
            final(self).wf(),
            r == old(self).owns(pfn, did),
            r ==> !final(self).tracked_pfn(pfn) && final(self).same_except(old(self), pfn),
            !r ==> *final(self) == *old(self),
    ))]
    pub fn revoke(&mut self, did: u16, pfn: u64) -> bool {
        let i = match self.search(pfn) {
            Ok(i) => i,
            Err(_) => {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(!self.owns(pfn, did)) by {
                        if self.owns(pfn, did) {
                            let m = choose|m: int| 0 <= m < self.len && self.pfn@[m] == pfn && self.did@[m] == did;
                        }
                    }
                }
                return false;
            }
        };
        if self.did[i] != did {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(!self.owns(pfn, did)) by {
                    if self.owns(pfn, did) {
                        lemma_exclusive(self, pfn, did, self.did@[i as int]);
                    }
                }
            }
            return false;
        }
        #[cfg(verus_keep_ghost)]
        let old_pfn = self.pfn;
        #[cfg(verus_keep_ghost)]
        let old_did = self.did;
        let mut k = i;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                i <= k < self.len <= N,
                self.len == old(self).len,
                self.pfn@.len() == N, self.did@.len() == N,
                old_pfn@ == old(self).pfn@, old_did@ == old(self).did@,
                forall|m: int| 0 <= m < i ==> self.pfn@[m] == old_pfn@[m] && self.did@[m] == old_did@[m],
                forall|m: int| i <= m < k ==> self.pfn@[m] == old_pfn@[m + 1] && self.did@[m] == old_did@[m + 1],
                forall|m: int| k < m < N ==> self.pfn@[m] == old_pfn@[m] && self.did@[m] == old_did@[m],
            decreases self.len - k,
        ))]
        while k + 1 < self.len {
            self.pfn[k] = self.pfn[k + 1];
            self.did[k] = self.did[k + 1];
            k += 1;
        }
        self.len -= 1;
        #[cfg(verus_keep_ghost)]
        proof! {
            let o = old(self);
            assert(k + 1 == o.len);
            assert forall|a: int, b: int| 0 <= a < b < self.len implies self.pfn@[a] < self.pfn@[b] by {
                if b < i { assert(o.pfn@[a] < o.pfn@[b]); }
                else if a >= i { assert(o.pfn@[a + 1] < o.pfn@[b + 1]); }
                else { assert(o.pfn@[a] < o.pfn@[b + 1]); }
            }
            assert(!self.tracked_pfn(pfn)) by {
                if self.tracked_pfn(pfn) {
                    let m = choose|m: int| 0 <= m < self.len && self.pfn@[m] == pfn;
                    if m < i { assert(o.pfn@[m] < o.pfn@[i as int]); }
                    else { assert(o.pfn@[i as int] < o.pfn@[m + 1]); }
                }
            }
            assert(o.owns(pfn, did)) by { assert(o.pfn@[i as int] == pfn && o.did@[i as int] == did); }
            assert forall|q: u64, d: u16| q != pfn implies (self.owns(q, d) <==> o.owns(q, d)) by {
                if self.owns(q, d) {
                    let m = choose|m: int| 0 <= m < self.len && self.pfn@[m] == q && self.did@[m] == d;
                    if m < i { assert(o.pfn@[m] == q && o.did@[m] == d); }
                    else { assert(o.pfn@[m + 1] == q && o.did@[m + 1] == d); }
                }
                if o.owns(q, d) {
                    let m = choose|m: int| 0 <= m < o.len && o.pfn@[m] == q && o.did@[m] == d;
                    if m < i { assert(self.pfn@[m] == q && self.did@[m] == d); }
                    else { assert(m != i); assert(self.pfn@[m - 1] == q && self.did@[m - 1] == d); }
                }
            }
        }
        true
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// @proves_module:iommu
    /// The ownership ledger never lets two domains own one frame, and stays
    /// sorted (strictly increasing frame numbers) after any grant/revoke mix.
    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_ledger_exclusive() {
        let mut l: DmaLedger<3> = DmaLedger::new();
        let pfn: u64 = kani::any();
        for _ in 0..3 {
            let did: u16 = kani::any();
            let p: u64 = kani::any();
            if kani::any() {
                let _ = l.grant(did, p);
            } else {
                let _ = l.revoke(did, p);
            }
        }
        // The sorted ledger (2ed7587) stays strictly increasing, which is
        // what makes its binary-search lookups exact.
        assert!(l.len <= 3);
        for i in 1..l.len {
            assert!(l.pfn[i - 1] < l.pfn[i]);
        }
        let d1: u16 = kani::any();
        let d2: u16 = kani::any();
        kani::assume(d1 != d2);
        let first = l.grant(d1, pfn).is_ok();
        let second = l.grant(d2, pfn).is_ok();
        assert!(!(first && second));
    }
}
