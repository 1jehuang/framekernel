//! PCID reuse protocol: a PCID handed to a new root is never loaded with
//! CR3 NOFLUSH on a CPU that may still cache entries of its previous owner.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/pcid_reuse.rs`).
//!
//! Protocol (production: `paging::pcid`):
//! - `release(p)` (root destroyed) first sets bit `p` in EVERY CPU's pending
//!   bitmap, then frees the slot. `assign` can hand `p` out only after that.
//! - `switch_pml4` on CPU `c` loading PCID `p`: if bit `p` is pending on `c`,
//!   clear it and invalidate PCID `p` and its KPTI partner on `c` BEFORE the
//!   CR3 load.
//! - A CPU caches entries of PCID `p` (or its partner) only while `p` is loaded.
//!
//! Invariant (`inv`): every entry a CPU caches for PCID `p` belongs to the
//! current owner epoch of `p`, or `p` is pending on that CPU. So when `p` is
//! loaded (pending cleared by a flush), every cached `p` entry is the current
//! owner's (`lemma_loaded_entries_current`). This holds whatever the TLB root
//! set does, so PCID reuse no longer depends on the scoped destroy shootdown.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Kernel PCIDs (bit 11 is the KPTI user partner bit).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PCIDS: usize = 2048;
/// Pending-bitmap words per CPU.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const WORDS: usize = PCIDS / 64;

/// Word index and bit mask of PCID `p` (kernel PCID, partner bit cleared).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 < WORDS,
        r.0 == (p as usize % PCIDS) / 64,
        r.1 == 1u64 << ((p as usize % PCIDS) % 64) as u64,
))]
#[inline]
pub fn bit(p: u16) -> (usize, u64) {
    let k = p as usize % PCIDS;
    (k / 64, 1u64 << (k % 64) as u64)
}

#[cfg(verus_keep_ghost)]
verus! {

/// Abstract machine. `tlb` holds (cpu, pcid, owner epoch) of cached entries
/// (a PCID and its KPTI partner share one kernel PCID here: they are
/// loaded, flushed and owned together).
pub struct St {
    pub epoch: Map<int, nat>,
    pub pending: spec_fn(int, int) -> bool,
    pub loaded: Map<int, int>,
    pub tlb: Set<(int, int, nat)>,
}

pub open spec fn wf(s: St, cpus: int, pcids: int) -> bool {
    &&& forall|p: int| 0 <= p < pcids ==> s.epoch.contains_key(p)
    &&& forall|c: int| 0 <= c < cpus ==> s.loaded.contains_key(c)
    &&& forall|c: int| 0 <= c < cpus ==> 0 <= #[trigger] s.loaded[c] < pcids
    &&& forall|e: (int, int, nat)| s.tlb.contains(e) ==> 0 <= e.0 < cpus && 0 <= e.1 < pcids
}

pub open spec fn inv(s: St) -> bool {
    forall|e: (int, int, nat)| #[trigger] s.tlb.contains(e) ==>
        e.2 == s.epoch[e.1] || (s.pending)(e.0, e.1)
}

/// `release(p)`: pending on every CPU, then a new owner epoch.
pub open spec fn release(s: St, cpus: int, p: int) -> St {
    St {
        epoch: s.epoch.insert(p, s.epoch[p] + 1),
        pending: |c: int, q: int| (s.pending)(c, q) || (0 <= c < cpus && q == p),
        loaded: s.loaded,
        tlb: s.tlb,
    }
}

/// `switch_pml4` on `c` to PCID `p`: flush `p` first if pending.
pub open spec fn load(s: St, c: int, p: int) -> St {
    if (s.pending)(c, p) {
        St {
            epoch: s.epoch,
            pending: |d: int, q: int| (s.pending)(d, q) && !(d == c && q == p),
            loaded: s.loaded.insert(c, p),
            tlb: s.tlb.filter(|e: (int, int, nat)| !(e.0 == c && e.1 == p)),
        }
    } else {
        St { loaded: s.loaded.insert(c, p), ..s }
    }
}

/// Mutant (no pending check): what NOFLUSH did before this protocol.
pub open spec fn load_noflush(s: St, c: int, p: int) -> St {
    St { loaded: s.loaded.insert(c, p), ..s }
}

/// The MMU on `c` caches an entry for the loaded PCID.
pub open spec fn fill(s: St, c: int) -> St {
    St { tlb: s.tlb.insert((c, s.loaded[c], s.epoch[s.loaded[c]])), ..s }
}

pub proof fn lemma_release(s: St, cpus: int, pcids: int, p: int)
    requires wf(s, cpus, pcids), inv(s), 0 <= p < pcids,
    ensures wf(release(s, cpus, p), cpus, pcids), inv(release(s, cpus, p)),
{
    let t = release(s, cpus, p);
    assert forall|e: (int, int, nat)| #[trigger] t.tlb.contains(e) implies
        e.2 == t.epoch[e.1] || (t.pending)(e.0, e.1) by {
        assert(s.tlb.contains(e));
    }
}

pub proof fn lemma_load(s: St, cpus: int, pcids: int, c: int, p: int)
    requires wf(s, cpus, pcids), inv(s), 0 <= c < cpus, 0 <= p < pcids,
    ensures
        wf(load(s, c, p), cpus, pcids),
        inv(load(s, c, p)),
        !(load(s, c, p).pending)(c, p),
{
    let t = load(s, c, p);
    assert forall|e: (int, int, nat)| #[trigger] t.tlb.contains(e) implies
        e.2 == t.epoch[e.1] || (t.pending)(e.0, e.1) by {
        assert(s.tlb.contains(e));
        if (s.pending)(e.0, e.1) {
            assert(!(e.0 == c && e.1 == p));
            assert((t.pending)(e.0, e.1));
        }
    }
}

pub proof fn lemma_fill(s: St, cpus: int, pcids: int, c: int)
    requires wf(s, cpus, pcids), inv(s), 0 <= c < cpus,
    ensures wf(fill(s, c), cpus, pcids), inv(fill(s, c)),
{
}

/// The guarantee: while `c` runs PCID `p` with nothing pending, every entry
/// it caches for `p` is the current owner's.
pub proof fn lemma_loaded_entries_current(s: St, c: int, p: int, e: (int, int, nat))
    requires inv(s), !(s.pending)(c, p), s.tlb.contains(e), e.0 == c, e.1 == p,
    ensures e.2 == s.epoch[p],
{
}

/// Without the pending check the guarantee fails: a CPU that cached `p` for
/// epoch 0, then `p` is released and reloaded with NOFLUSH, still holds the
/// old owner's entry while running the new owner.
pub proof fn lemma_noflush_is_unsound()
{
    let s0 = St {
        epoch: Map::empty().insert(0int, 0nat),
        pending: |c: int, q: int| false,
        loaded: Map::empty().insert(0int, 0int),
        tlb: Set::empty(),
    };
    let s1 = fill(s0, 0);
    let s2 = release(s1, 1, 0);
    let s3 = load_noflush(s2, 0, 0);
    assert(s3.tlb.contains((0int, 0int, 0nat)));
    assert(s3.epoch[0] == 1);
    // Running `p` = 0 with an entry of epoch 0: only `pending` (which
    // `load_noflush` ignores) excuses it, and `load` would have flushed it.
    assert((s3.pending)(0int, 0int));
    assert(!load(s2, 0, 0).tlb.contains((0int, 0int, 0nat)));
}

} // verus!
