//! Map counts of shared read-only frames ([`crate::mm::SharedFrame`]).
//!
//! A shared frame is referenced by one owner token
//! ([`crate::mm::SharedOwner`], e.g. the kernel's shared page cache) plus one
//! reference per present `FLAG_SHARED` leaf in any page table. The frame
//! returns to the allocator only when the last reference goes, so a page
//! cache can drop an entry while tenants still map the frame, and a frame is
//! never freed while any PTE (on any CPU, after shootdown) can reach it.
//!
//! The state machine ([`step`]) and the table ([`RefTable`]) are pure and
//! allocation-free so Kani covers them without page tables. The table is a
//! fixed-capacity open-addressing map (linear probing, backward-shift
//! deletion, element loops only).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[path = "shared_admission.rs"]
#[cfg(not(verus_keep_ghost))]
mod admission;
#[cfg(not(verus_keep_ghost))]
pub(crate) use admission::Registry;

/// One reference-count transition.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefOp {
    /// A new PTE (or fork alias) maps the frame.
    Inc,
    /// A PTE was removed (after its shootdown) or the owner released.
    Dec,
}

/// Outcome of a valid transition.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefStep {
    /// Frame stays live with this many references.
    Keep(u32),
    /// Last reference gone: the frame must return to the allocator.
    Free,
}

/// A transition that must be refused (never panics, never wraps).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefErr {
    /// The frame is not tracked (never shared, already freed, or forged).
    Untracked,
    /// Inc at `u32::MAX`.
    Saturated,
}

/// Pure transition from `count` (`0` = untracked).
///
/// Verified (Verus, FA-4 refcount conservation, any `count`): Inc adds
/// exactly one reference and Dec removes exactly one; an untracked (0) frame
/// is never revived; the count never wraps; `Free` is returned exactly when
/// the last reference goes, never while one remains.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        count == 0 ==> r == Err::<RefStep, RefErr>(RefErr::Untracked),
        op == RefOp::Inc && count == u32::MAX ==> r == Err::<RefStep, RefErr>(RefErr::Saturated),
        op == RefOp::Inc && 0 < count < u32::MAX ==> r == Ok::<RefStep, RefErr>(RefStep::Keep((count + 1) as u32)),
        op == RefOp::Dec && count == 1 ==> r == Ok::<RefStep, RefErr>(RefStep::Free),
        op == RefOp::Dec && count > 1 ==> r == Ok::<RefStep, RefErr>(RefStep::Keep((count - 1) as u32)),
        r == Ok::<RefStep, RefErr>(RefStep::Free) ==> op == RefOp::Dec && count == 1,
))]
#[inline]
pub(crate) const fn step(count: u32, op: RefOp) -> Result<RefStep, RefErr> {
    match op {
        RefOp::Inc => {
            if count == 0 {
                Err(RefErr::Untracked)
            } else if count == u32::MAX {
                Err(RefErr::Saturated)
            } else {
                Ok(RefStep::Keep(count + 1))
            }
        }
        RefOp::Dec => {
            if count == 0 {
                Err(RefErr::Untracked)
            } else if count == 1 {
                Ok(RefStep::Free)
            } else {
                Ok(RefStep::Keep(count - 1))
            }
        }
    }
}

/// Frames tracked at once. Beyond this `register` fails and callers fall
/// back to private (unshared) frames.
#[cfg(not(kani))]
pub(crate) const CAPACITY: usize = 1 << 17;
#[cfg(kani)]
pub(crate) const CAPACITY: usize = 4;

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
struct Slot {
    addr: u64,
    count: u32,
}

#[cfg(verus_keep_ghost)]
verus! {

/// Spec mirror of [`step`] (equal by `step`'s postcondition).
pub(crate) open spec fn step_spec(count: u32, op: RefOp) -> Result<RefStep, RefErr> {
    if count == 0 { Err(RefErr::Untracked) } else {
        match op {
            RefOp::Inc => if count == u32::MAX { Err(RefErr::Saturated) } else { Ok(RefStep::Keep((count + 1) as u32)) },
            RefOp::Dec => if count == 1 { Ok(RefStep::Free) } else { Ok(RefStep::Keep((count - 1) as u32)) },
        }
    }
}

/// Cyclic successor of slot `i` in a table of `n` slots.
pub open spec fn nxt(i: int, n: int) -> int { if i + 1 == n { 0 } else { i + 1 } }

/// Slot `d` steps after `h` (cyclic, `0 <= h, d < n`).
pub open spec fn pos(h: int, d: int, n: int) -> int { if h + d < n { h + d } else { h + d - n } }

/// Steps from `h` forward to `j` (cyclic).
pub open spec fn dist(h: int, j: int, n: int) -> int { if h <= j { j - h } else { j + n - h } }

/// Home slot of a key (the hash itself is trusted to be a function; see `home`).
pub uninterp spec fn hm(a: u64, n: int) -> int;

spec fn occ(s: Seq<Slot>, i: int) -> bool { s[i].addr != 0 }

/// Occupied slots among `s[..k]`.
spec fn cnt(s: Seq<Slot>, k: int) -> nat
    decreases k,
{
    if k <= 0 { 0 } else { cnt(s, k - 1) + if s[k - 1].addr != 0 { 1nat } else { 0nat } }
}

/// Slot-local well-formedness: count > 0 exactly on occupied slots, keys
/// unique, homes in range.
spec fn base(s: Seq<Slot>, n: int) -> bool {
    &&& s.len() == n && n > 0
    &&& forall|i: int| #![trigger s[i]] 0 <= i < n ==> (occ(s, i) <==> s[i].count > 0)
    &&& forall|i: int, j: int| #![trigger s[i], s[j]] 0 <= i < n && 0 <= j < n && i != j && occ(s, i) ==> s[i].addr != s[j].addr
    &&& forall|j: int| 0 <= j < n && occ(s, j) ==> 0 <= #[trigger] hm(s[j].addr, n) < n
}

/// Linear-probing invariant: every slot on the probe path from a key's home
/// to its slot is occupied.
spec fn probe_all(s: Seq<Slot>, n: int) -> bool {
    forall|k: int, d: int| 0 <= k < n && occ(s, k) && 0 <= d < dist(hm(s[k].addr, n), k, n)
        ==> occ(s, #[trigger] pos(hm(s[k].addr, n), d, n))
}

/// Probing invariant during backward-shift deletion: a path may cross the
/// (empty) `hole` only for keys at or beyond the scan position `j`.
spec fn probe_ex(s: Seq<Slot>, n: int, hole: int, j: int) -> bool {
    forall|k: int, d: int| 0 <= k < n && occ(s, k) && 0 <= d < dist(hm(s[k].addr, n), k, n)
        ==> occ(s, #[trigger] pos(hm(s[k].addr, n), d, n))
            || (pos(hm(s[k].addr, n), d, n) == hole && dist(hole, k, n) >= dist(hole, j, n))
}

/// Table well-formedness.
spec fn wf(s: Seq<Slot>, n: int) -> bool { base(s, n) && probe_all(s, n) }

/// Abstract map: references held on frame `a` (0 = untracked).
spec fn lookup(s: Seq<Slot>, n: int, a: u64) -> u32 {
    if exists|i: int| 0 <= i < n && occ(s, i) && s[i].addr == a {
        s[choose|i: int| 0 <= i < n && occ(s, i) && s[i].addr == a].count
    } else { 0 }
}

/// Every occupied slot of `s` appears (same key, same count) in `t`.
spec fn sub(s: Seq<Slot>, t: Seq<Slot>, n: int, skip: u64) -> bool {
    forall|i: int| 0 <= i < n && occ(s, i) && s[i].addr != skip
        ==> exists|k: int| 0 <= k < n && occ(t, k) && #[trigger] t[k] == s[i]
}

proof fn lemma_pos(h: int, d: int, j: int, n: int)
    requires 0 <= h < n, 0 <= j < n, 0 <= d < n,
    ensures
        0 <= pos(h, d, n) < n,
        pos(h, dist(h, j, n), n) == j,
        0 <= dist(h, j, n) < n,
        dist(h, pos(h, d, n), n) == d,
        d + 1 < n ==> pos(h, d + 1, n) == nxt(pos(h, d, n), n),
{}

proof fn lemma_shift(h: int, d: int, y: int, n: int)
    requires 0 <= h < n, 0 <= d, 0 <= y, d + y < n,
    ensures
        0 <= pos(h, d, n) < n,
        pos(h, d + y, n) == pos(pos(h, d, n), y, n),
        d <= dist(h, pos(h, d + y, n), n) ==> dist(h, pos(h, d + y, n), n) == d + y,
{}

/// Splitting a path at an intermediate slot.
proof fn lemma_split(h: int, d: int, k: int, n: int)
    requires 0 <= h < n, 0 <= k < n, 0 <= d <= dist(h, k, n),
    ensures dist(h, k, n) == d + dist(pos(h, d, n), k, n), 0 <= pos(h, d, n) < n,
{}

proof fn lemma_nxt(j: int, e: int, n: int)
    requires 0 <= j < n, 0 <= e < n, j != e, n >= 2,
    ensures 0 <= nxt(j, n) < n, nxt(j, n) != j,
        dist(nxt(j, n), e, n) + 1 == dist(j, e, n),
        forall|a: int| 0 <= a < n && nxt(j, n) != a ==> dist(a, nxt(j, n), n) == dist(a, j, n) + 1,
        dist(j, nxt(j, n), n) == 1,
{}

proof fn lemma_sub_trans(a: Seq<Slot>, b: Seq<Slot>, c: Seq<Slot>, n: int, skip: u64)
    requires sub(a, b, n, skip), sub(b, c, n, 0),
    ensures sub(a, c, n, skip),
{
    assert forall|i: int| 0 <= i < n && occ(a, i) && a[i].addr != skip
        implies exists|k: int| 0 <= k < n && occ(c, k) && #[trigger] c[k] == a[i] by {
        let m = choose|m: int| 0 <= m < n && occ(b, m) && #[trigger] b[m] == a[i];
        assert(b[m].addr != 0);
        let k = choose|k: int| 0 <= k < n && occ(c, k) && #[trigger] c[k] == b[m];
    }
}

/// One backward shift: the entry at `j` (whose home is not in `(hole, j]`)
/// moves into the hole, `j` becomes the hole.
proof fn lemma_move(s: Seq<Slot>, n: int, hole: int, j: int)
    requires
        base(s, n), n >= 2, 0 <= hole < n, 0 <= j < n, hole != j,
        !occ(s, hole), occ(s, j), probe_ex(s, n, hole, j),
        !(1 <= dist(hole, hm(s[j].addr, n), n) <= dist(hole, j, n)),
    ensures ({
        let t = s.update(hole, s[j]).update(j, Slot { addr: 0, count: 0 });
        &&& base(t, n)
        &&& probe_ex(t, n, j, nxt(j, n))
        &&& cnt(t, n) == cnt(s, n)
        &&& !occ(t, j) && occ(t, hole)
        &&& forall|i: int| 0 <= i < n && i != j && i != hole ==> t[i] == s[i]
        &&& sub(s, t, n, 0) && sub(t, s, n, 0)
    }),
{
    let v = s[j];
    let z = Slot { addr: 0, count: 0 };
    let mid = s.update(hole, v);
    let t = mid.update(j, z);
    lemma_cnt_update(s, hole, v, n);
    lemma_cnt_update(mid, j, z, n);
    let h = hm(v.addr, n);
    assert(0 <= h < n);
    lemma_pos(h, 0, hole, n);
    lemma_pos(h, 0, j, n);
    lemma_pos(hole, 0, j, n);
    assert(dist(h, hole, n) < dist(h, j, n));
    assert forall|i: int, k: int| 0 <= i < n && 0 <= k < n && i != k && occ(t, i)
        implies t[i].addr != t[k].addr by {
        let si = if i == hole { j } else { i };
        let sk = if k == hole { j } else { k };
        assert(t[i] == s[si]);
        if k != j { assert(t[k] == s[sk]); }
    }
    assert forall|k: int, d: int| 0 <= k < n && occ(t, k) && 0 <= d < dist(hm(t[k].addr, n), k, n)
        implies occ(t, #[trigger] pos(hm(t[k].addr, n), d, n))
            || (pos(hm(t[k].addr, n), d, n) == j && dist(j, k, n) >= dist(j, nxt(j, n), n)) by {
        let hk = hm(t[k].addr, n);
        lemma_pos(j, 0, k, n);
        if k == hole {
            assert(t[k] == v);
            lemma_pos(h, d, hole, n);
            assert(d < dist(h, j, n));
            assert(occ(s, pos(h, d, n)) || pos(h, d, n) == hole);
            assert(pos(h, d, n) != hole);
            assert(pos(h, d, n) != j);
        } else {
            assert(t[k] == s[k]);
            assert(occ(s, pos(hk, d, n)) || pos(hk, d, n) == hole);
        }
    }
    assert(sub(s, t, n, 0)) by {
        assert forall|i: int| 0 <= i < n && occ(s, i) && s[i].addr != 0
            implies exists|m: int| 0 <= m < n && occ(t, m) && #[trigger] t[m] == s[i] by {
            if i == j { assert(t[hole] == s[i]); } else { assert(t[i] == s[i]); }
        }
    }
    assert(sub(t, s, n, 0)) by {
        assert forall|i: int| 0 <= i < n && occ(t, i) && t[i].addr != 0
            implies exists|m: int| 0 <= m < n && occ(s, m) && #[trigger] s[m] == t[i] by {
            if i == hole { assert(s[j] == t[i]); } else { assert(s[i] == t[i]); }
        }
    }
}

/// The entry at `j` stays (its home is in `(hole, j]`): its path avoids the hole.
proof fn lemma_keep(s: Seq<Slot>, n: int, hole: int, j: int)
    requires
        base(s, n), n >= 2, 0 <= hole < n, 0 <= j < n, hole != j, nxt(j, n) != hole,
        occ(s, j), probe_ex(s, n, hole, j),
        1 <= dist(hole, hm(s[j].addr, n), n) <= dist(hole, j, n),
    ensures probe_ex(s, n, hole, nxt(j, n)),
{
    let h = hm(s[j].addr, n);
    lemma_pos(hole, 0, j, n);
    lemma_pos(hole, 0, nxt(j, n), n);
    assert(dist(hole, nxt(j, n), n) == dist(hole, j, n) + 1);
    assert forall|k: int, d: int| 0 <= k < n && occ(s, k) && 0 <= d < dist(hm(s[k].addr, n), k, n)
        implies occ(s, #[trigger] pos(hm(s[k].addr, n), d, n))
            || (pos(hm(s[k].addr, n), d, n) == hole && dist(hole, k, n) >= dist(hole, nxt(j, n), n)) by {
        let hk = hm(s[k].addr, n);
        lemma_pos(hole, 0, k, n);
        if !occ(s, pos(hk, d, n)) && k == j {
            lemma_pos(hole, dist(hole, h, n), h, n);
            lemma_shift(hole, dist(hole, h, n), d, n);
            lemma_split(h, d, j, n);
            lemma_split(hole, dist(hole, h, n), j, n);
            lemma_pos(hole, dist(hole, h, n) + d, 0, n);
        }
    }
}

/// Deletion ends at an empty slot `j`: nothing beyond it can cross the hole.
proof fn lemma_exit(s: Seq<Slot>, n: int, hole: int, j: int)
    requires base(s, n), 0 <= hole < n, 0 <= j < n, hole != j, !occ(s, j), probe_ex(s, n, hole, j),
    ensures probe_all(s, n),
{
    assert forall|k: int, d: int| 0 <= k < n && occ(s, k) && 0 <= d < dist(hm(s[k].addr, n), k, n)
        implies occ(s, #[trigger] pos(hm(s[k].addr, n), d, n)) by {
        let hk = hm(s[k].addr, n);
        if !occ(s, pos(hk, d, n)) {
            let y = dist(hole, j, n);
            lemma_split(hk, d, k, n);
            lemma_pos(hole, 0, k, n);
            lemma_pos(hole, 0, j, n);
            lemma_pos(hole, y, j, n);
            lemma_shift(hk, d, y, n);
            assert(pos(hk, d + y, n) == j);
            assert(occ(s, pos(hk, d + y, n)) || pos(hk, d + y, n) == hole);
        }
    }
}

proof fn lemma_cnt_update(s: Seq<Slot>, i: int, v: Slot, k: int)
    requires 0 <= i < s.len(), 0 <= k <= s.len(),
    ensures cnt(s.update(i, v), k) + (if i < k && s[i].addr != 0 { 1int } else { 0int })
        == cnt(s, k) + (if i < k && v.addr != 0 { 1int } else { 0int }),
    decreases k,
{
    if k > 0 { lemma_cnt_update(s, i, v, k - 1); }
}

/// If every slot of `s[..k]` but `h` is occupied, at least `k - 1` are.
proof fn lemma_cnt_full(s: Seq<Slot>, h: int, k: int)
    requires 0 <= k <= s.len(), forall|i: int| 0 <= i < k && i != h ==> occ(s, i),
    ensures cnt(s, k) + 1 >= k,
            (h < 0 || h >= k) ==> cnt(s, k) == k,
    decreases k,
{
    if k > 0 {
        lemma_cnt_full(s, h, k - 1);
        if k - 1 != h { assert(occ(s, k - 1)); }
    }
}

proof fn lemma_cnt_bound(s: Seq<Slot>, k: int)
    requires 0 <= k <= s.len(),
    ensures cnt(s, k) <= k,
    decreases k,
{
    if k > 0 { lemma_cnt_bound(s, k - 1); }
}

/// Fewer than `n - 1` occupied slots: some slot other than `h` is empty.
proof fn lemma_two_empty(s: Seq<Slot>, n: int, h: int) -> (e: int)
    requires s.len() == n, cnt(s, n) + 2 <= n,
    ensures 0 <= e < n, e != h, !occ(s, e),
{
    if forall|i: int| 0 <= i < n && i != h ==> occ(s, i) {
        lemma_cnt_full(s, h, n);
        assert(false);
        0
    } else {
        choose|i: int| 0 <= i < n && i != h && !occ(s, i)
    }
}

/// Unique keys: lookup reads the slot holding the key.
proof fn lemma_lookup(s: Seq<Slot>, n: int, i: int)
    requires wf(s, n), 0 <= i < n, occ(s, i),
    ensures lookup(s, n, s[i].addr) == s[i].count,
{
    let a = s[i].addr;
    assert(exists|k: int| 0 <= k < n && occ(s, k) && s[k].addr == a);
    let k = choose|k: int| 0 <= k < n && occ(s, k) && s[k].addr == a;
    assert(k == i);
}

proof fn lemma_lookup_absent(s: Seq<Slot>, n: int, a: u64)
    requires forall|i: int| 0 <= i < n && occ(s, i) ==> s[i].addr != a,
    ensures lookup(s, n, a) == 0,
{}

/// Same occupied entries (up to `skip`, absent from `t`) => same lookup.
proof fn lemma_same_map(s: Seq<Slot>, t: Seq<Slot>, n: int, skip: u64)
    requires wf(s, n), wf(t, n), sub(s, t, n, skip), sub(t, s, n, 0),
        forall|k: int| 0 <= k < n && occ(t, k) ==> t[k].addr != skip,
    ensures forall|b: u64| b != skip ==> lookup(t, n, b) == lookup(s, n, b),
{
    assert forall|b: u64| b != skip implies lookup(t, n, b) == lookup(s, n, b) by {
        if exists|i: int| 0 <= i < n && occ(s, i) && s[i].addr == b {
            let i = choose|i: int| 0 <= i < n && occ(s, i) && s[i].addr == b;
            let k = choose|k: int| 0 <= k < n && occ(t, k) && t[k] == s[i];
            lemma_lookup(s, n, i);
            lemma_lookup(t, n, k);
        } else if exists|k: int| 0 <= k < n && occ(t, k) && t[k].addr == b {
            let k = choose|k: int| 0 <= k < n && occ(t, k) && t[k].addr == b;
            assert(t[k].addr != 0);
            let i = choose|i: int| 0 <= i < n && occ(s, i) && s[i] == t[k];
            assert(false);
        }
    }
}

} // verus!

/// Fixed-capacity map: frame address -> reference count (> 0).
///
/// Verified (Verus, FA-4 table level, any capacity `N >= 4`, any key set and
/// history, given only that the hash is a function into `0..N`): `register`,
/// `count` and `apply` refine an abstract map `lookup`: `apply` changes only
/// the addressed frame's count, by exactly [`step`]; an untracked frame is
/// refused; `Free` removes it; backward-shift deletion keeps every other key
/// with its count and reachable (linear-probing invariant `wf`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct RefTable<const N: usize> {
    /// Address and count share one slot so a probe touches one cache line.
    /// `addr == 0` = empty slot (frame 0 is never handed out).
    slots: [Slot; N],
    len: usize,
}

#[cfg(verus_keep_ghost)]
verus! {
impl<const N: usize> RefTable<N> {
    pub(crate) closed spec fn inv(&self) -> bool {
        &&& N >= 4
        &&& wf(self.slots@, N as int)
        &&& self.len == cnt(self.slots@, N as int)
        &&& self.len <= N - N / 4
    }

    spec fn spec_next(i: int) -> int { nxt(i, N as int) }

    pub(crate) closed spec fn spec_len(&self) -> usize { self.len }

    pub(crate) closed spec fn map(&self, a: u64) -> u32 { lookup(self.slots@, N as int, a) }
}
} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl<const N: usize> RefTable<N> {
    #[cfg_attr(verus_keep_ghost, verifier::external_body)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires N >= 4,
        ensures r.inv(), forall|a: u64| r.map(a) == 0,
    ))]
    pub(crate) const fn new() -> Self {
        Self {
            slots: [Slot { addr: 0, count: 0 }; N],
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// References beyond one per tracked frame: mapping references still
    /// held by page-table leaves when every frame has exactly its owner.
    #[cfg_attr(verus_keep_ghost, verifier::external)]
    pub(crate) fn extra_refs(&self) -> u64 {
        self.slots
            .iter()
            .filter(|s| s.addr != 0)
            .map(|s| u64::from(s.count.saturating_sub(1)))
            .sum()
    }

    /// Trusted only to be a function of `addr` into `0..N`.
    #[inline]
    #[cfg_attr(verus_keep_ghost, verifier::external_body)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires N > 0,
        ensures r < N, r as int == hm(addr, N as int),
    ))]
    fn home(addr: u64) -> usize {
        ((addr >> 12).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as usize % N
    }

    #[inline]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires i < N,
        ensures r as int == nxt(i as int, N as int),
    ))]
    fn next(i: usize) -> usize {
        if i + 1 == N { 0 } else { i + 1 }
    }

    /// Slot holding `addr`, if tracked.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires wf(self.slots@, N as int),
        ensures match r {
            Some(i) => i < N && occ(self.slots@, i as int) && self.slots@[i as int].addr == addr,
            None => forall|k: int| 0 <= k < N && occ(self.slots@, k) ==> self.slots@[k].addr != addr,
        },
    ))]
    fn find(&self, addr: u64) -> Option<usize> {
        if addr == 0 {
            return None;
        }
        let h = Self::home(addr);
        let mut i = h;
        let mut probes = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                wf(self.slots@, N as int), h < N, h as int == hm(addr, N as int), addr != 0,
                probes <= N, probes < N ==> i as int == pos(h as int, probes as int, N as int),
                i < N,
                forall|d: int| 0 <= d < probes ==> occ(self.slots@, #[trigger] pos(h as int, d, N as int))
                    && self.slots@[pos(h as int, d, N as int)].addr != addr,
            decreases N - probes,
        ))]
        while probes < N {
            if self.slots[i].addr == addr {
                return Some(i);
            }
            if self.slots[i].addr == 0 {
                #[cfg(verus_keep_ghost)]
                proof! {
                    let s = self.slots@;
                    assert forall|k: int| 0 <= k < N && occ(s, k) implies s[k].addr != addr by {
                        if s[k].addr == addr {
                            lemma_pos(h as int, 0, k, N as int);
                            let dk = dist(h as int, k, N as int);
                            lemma_pos(h as int, dk, k, N as int);
                            if dk < probes {
                                assert(s[pos(h as int, dk, N as int)].addr != addr);
                            } else if dk > probes {
                                assert(occ(s, pos(hm(s[k].addr, N as int), probes as int, N as int)));
                            }
                        }
                    }
                }
                return None;
            }
            #[cfg(verus_keep_ghost)]
            proof! { lemma_pos(h as int, probes as int, 0, N as int); }
            i = Self::next(i);
            probes += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let s = self.slots@;
            assert forall|k: int| 0 <= k < N && occ(s, k) implies s[k].addr != addr by {
                if s[k].addr == addr {
                    let dk = dist(h as int, k, N as int);
                    lemma_pos(h as int, 0, k, N as int);
                    assert(s[pos(h as int, dk, N as int)].addr != addr);
                }
            }
        }
        None
    }

    /// Current count (0 if untracked).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.inv(),
        ensures r == self.map(addr),
    ))]
    pub(crate) fn count(&self, addr: u64) -> u32 {
        match self.find(addr) {
            Some(i) => {
                #[cfg(verus_keep_ghost)]
                proof! { lemma_lookup(self.slots@, N as int, i as int); }
                self.slots[i].count
            }
            None => 0,
        }
    }

    /// Start tracking `addr` with one (owner) reference. Fails if it is
    /// already tracked, is 0, or the table is at its load limit (3/4).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).inv(),
        ensures
            final(self).inv(),
            r == (addr != 0 && old(self).map(addr) == 0 && old(self).spec_len() < N - N / 4),
            r ==> final(self).map(addr) == 1,
            forall|b: u64| b != addr ==> final(self).map(b) == old(self).map(b),
            !r ==> final(self).map(addr) == old(self).map(addr),
    ))]
    pub(crate) fn register(&mut self, addr: u64) -> bool {
        if addr == 0 || self.len >= N - N / 4 {
            return false;
        }
        if let Some(_i) = self.find(addr) {
            #[cfg(verus_keep_ghost)]
            proof! { lemma_lookup(self.slots@, N as int, _i as int); }
            return false;
        }
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost s0 = self.slots@; }
        #[cfg(verus_keep_ghost)]
        proof! { lemma_lookup_absent(s0, N as int, addr); }
        let h = Self::home(addr);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost e = lemma_two_empty(s0, N as int, -1); }
        let mut i = h;
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost mut p: int = 0; }
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                self.slots@ == s0, wf(s0, N as int), h < N, i < N,
                0 <= e < N, !occ(s0, e),
                0 <= p <= dist(h as int, e, N as int),
                i as int == pos(h as int, p, N as int),
                forall|d: int| 0 <= d < p ==> occ(s0, #[trigger] pos(h as int, d, N as int)),
            decreases dist(h as int, e, N as int) - p,
        ))]
        while self.slots[i].addr != 0 {
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_pos(h as int, p, e, N as int);
                lemma_pos(h as int, dist(h as int, e, N as int), e, N as int);
                if p == dist(h as int, e, N as int) { assert(false); }
            }
            i = Self::next(i);
            #[cfg(verus_keep_ghost)]
            proof! { p = p + 1; }
        }
        self.slots[i] = Slot { addr, count: 1 };
        self.len += 1;
        #[cfg(verus_keep_ghost)]
        proof! {
            let n = N as int;
            let s = self.slots@;
            lemma_pos(h as int, p, e, n);
            lemma_cnt_update(s0, i as int, Slot { addr, count: 1 }, n);
            assert(s == s0.update(i as int, Slot { addr, count: 1 }));
            assert forall|j: int, d: int| 0 <= j < n && occ(s, j) && 0 <= d < dist(hm(s[j].addr, n), j, n)
                implies occ(s, #[trigger] pos(hm(s[j].addr, n), d, n)) by {
                if j == i as int {
                    lemma_pos(h as int, p, i as int, n);
                    lemma_pos(h as int, d, i as int, n);
                } else {
                    assert(occ(s0, pos(hm(s0[j].addr, n), d, n)));
                }
            }
            assert forall|a: int, b: int| 0 <= a < n && 0 <= b < n && a != b && occ(s, a)
                implies s[a].addr != s[b].addr by {
                if a == i as int {
                    assert(s[b] == s0[b]);
                } else if b == i as int {
                    assert(s[a] == s0[a]);
                } else {
                    assert(s[a] == s0[a] && s[b] == s0[b]);
                }
            }
            assert forall|a: int| 0 <= a < n && occ(s, a) implies (#[trigger] hm(s[a].addr, n)) >= 0 && hm(s[a].addr, n) < n by {
                if a != i as int { assert(s[a] == s0[a]); }
            }
            assert(base(s, n));
            assert(wf(s, n));
            lemma_lookup(s, n, i as int);
            assert(sub(s0, s, n, 0)) by {
                assert forall|k: int| 0 <= k < n && occ(s0, k) && s0[k].addr != 0
                    implies exists|m: int| 0 <= m < n && occ(s, m) && #[trigger] s[m] == s0[k] by {
                    assert(s[k] == s0[k]);
                }
            }
            assert(sub(s, s0, n, addr)) by {
                assert forall|k: int| 0 <= k < n && occ(s, k) && s[k].addr != addr
                    implies exists|m: int| 0 <= m < n && occ(s0, m) && #[trigger] s0[m] == s[k] by {
                    assert(s0[k] == s[k]);
                }
            }
            assert forall|b: u64| b != addr implies lookup(s, n, b) == lookup(s0, n, b) by {
                if exists|k: int| 0 <= k < n && occ(s0, k) && s0[k].addr == b {
                    let k = choose|k: int| 0 <= k < n && occ(s0, k) && s0[k].addr == b;
                    lemma_lookup(s0, n, k);
                    lemma_lookup(s, n, k);
                } else {
                    assert forall|k: int| 0 <= k < n && occ(s, k) implies s[k].addr != b by {
                        if k != i as int { assert(s[k] == s0[k]); }
                    }
                }
            }
        }
        true
    }

    /// Apply `op` to `addr`. On `Free` the entry is removed.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires old(self).inv(),
        ensures
            final(self).inv(),
            old(self).map(addr) == 0 ==> r == Err::<RefStep, RefErr>(RefErr::Untracked),
            old(self).map(addr) != 0 ==> r == step_spec(old(self).map(addr), op),
            final(self).map(addr) == match r {
                Ok(RefStep::Keep(c)) => c,
                Ok(RefStep::Free) => 0u32,
                Err(_) => old(self).map(addr),
            },
            forall|b: u64| b != addr ==> final(self).map(b) == old(self).map(b),
    ))]
    pub(crate) fn apply(&mut self, addr: u64, op: RefOp) -> Result<RefStep, RefErr> {
        let Some(i) = self.find(addr) else {
            #[cfg(verus_keep_ghost)]
            proof! { lemma_lookup_absent(self.slots@, N as int, addr); }
            return Err(RefErr::Untracked);
        };
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost s0 = self.slots@; }
        #[cfg(verus_keep_ghost)]
        proof! { lemma_lookup(s0, N as int, i as int); }
        let r = step(self.slots[i].count, op)?;
        match r {
            RefStep::Keep(c) => {
                self.slots[i].count = c;
                #[cfg(verus_keep_ghost)]
                proof! {
                    let n = N as int;
                    let s = self.slots@;
                    let v = Slot { addr, count: c };
                    assert(s == s0.update(i as int, v));
                    lemma_cnt_update(s0, i as int, v, n);
                    assert forall|j: int, d: int| 0 <= j < n && occ(s, j) && 0 <= d < dist(hm(s[j].addr, n), j, n)
                        implies occ(s, #[trigger] pos(hm(s[j].addr, n), d, n)) by {
                        assert(occ(s0, pos(hm(s0[j].addr, n), d, n)));
                    }
                    assert(c > 0);
                    assert forall|a: int, b: int| 0 <= a < n && 0 <= b < n && a != b && occ(s, a)
                        implies s[a].addr != s[b].addr by {
                        assert(s[a].addr == s0[a].addr && s[b].addr == s0[b].addr);
                    }
                    assert forall|a: int| 0 <= a < n implies (occ(s, a) <==> s[a].count > 0) by {
                        if a != i as int { assert(s[a] == s0[a]); }
                    }
                    assert forall|a: int| 0 <= a < n && occ(s, a) implies (#[trigger] hm(s[a].addr, n)) >= 0 && hm(s[a].addr, n) < n by {
                        assert(s[a].addr == s0[a].addr);
                    }
                    assert(base(s, n));
                    assert(wf(s, n));
                    lemma_lookup(s, n, i as int);
                    assert forall|b: u64| b != addr implies lookup(s, n, b) == lookup(s0, n, b) by {
                        if exists|k: int| 0 <= k < n && occ(s0, k) && s0[k].addr == b {
                            let k = choose|k: int| 0 <= k < n && occ(s0, k) && s0[k].addr == b;
                            lemma_lookup(s0, n, k);
                            lemma_lookup(s, n, k);
                        }
                    }
                }
            }
            RefStep::Free => self.remove_slot(i),
        }
        Ok(r)
    }

    /// Backward-shift deletion: keeps every remaining key reachable from its
    /// home slot without tombstones.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).inv(), hole < N, occ(old(self).slots@, hole as int),
        ensures
            final(self).inv(),
            final(self).map(old(self).slots@[hole as int].addr) == 0,
            forall|b: u64| b != old(self).slots@[hole as int].addr ==> final(self).map(b) == old(self).map(b),
    ))]
    fn remove_slot(&mut self, mut hole: usize) {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost s0 = self.slots@; }
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost key = s0[hole as int].addr; }
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost n = N as int; }
        self.slots[hole] = Slot { addr: 0, count: 0 };
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost s1 = self.slots@; }
        #[cfg(verus_keep_ghost)]
        proof! {
            let z = Slot { addr: 0, count: 0 };
            assert(s1 == s0.update(hole as int, z));
            lemma_cnt_update(s0, hole as int, z, n);
            assert(base(s1, n)) by {
                assert forall|i: int, k: int| 0 <= i < n && 0 <= k < n && i != k && occ(s1, i)
                    implies s1[i].addr != s1[k].addr by {
                    assert(i != hole as int);
                    assert(s1[i] == s0[i]);
                    if k != hole as int { assert(s1[k] == s0[k]); assert(s0[i].addr != s0[k].addr); }
                    else { assert(s1[k].addr == 0); }
                }
                assert forall|i: int| 0 <= i < n implies (occ(s1, i) <==> s1[i].count > 0) by {
                    if i != hole as int { assert(s1[i] == s0[i]); }
                }
                assert forall|i: int| 0 <= i < n && occ(s1, i) implies (#[trigger] hm(s1[i].addr, n)) >= 0 && hm(s1[i].addr, n) < n by {
                    assert(s1[i] == s0[i]);
                }
            }
            assert(probe_ex(s1, n, hole as int, Self::spec_next(hole as int))) by {
                lemma_pos(hole as int, 0, hole as int, n);
                assert forall|k: int, d: int| 0 <= k < n && occ(s1, k) && 0 <= d < dist(hm(s1[k].addr, n), k, n)
                    implies occ(s1, #[trigger] pos(hm(s1[k].addr, n), d, n))
                        || (pos(hm(s1[k].addr, n), d, n) == hole as int
                            && dist(hole as int, k, n) >= dist(hole as int, nxt(hole as int, n), n)) by {
                    assert(s1[k] == s0[k]);
                    lemma_pos(hole as int, 0, k, n);
                    assert(occ(s0, pos(hm(s0[k].addr, n), d, n)));
                }
            }
            assert(sub(s0, s1, n, key)) by {
                assert forall|i: int| 0 <= i < n && occ(s0, i) && s0[i].addr != key
                    implies exists|m: int| 0 <= m < n && occ(s1, m) && #[trigger] s1[m] == s0[i] by {
                    assert(s1[i] == s0[i]);
                }
            }
            assert(sub(s1, s0, n, 0)) by {
                assert forall|i: int| 0 <= i < n && occ(s1, i) && s1[i].addr != 0
                    implies exists|m: int| 0 <= m < n && occ(s0, m) && #[trigger] s0[m] == s1[i] by {
                    assert(s0[i] == s1[i]);
                }
            }
        }
        self.len -= 1;
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost e = lemma_two_empty(s1, n, hole as int); }
        let mut j = Self::next(hole);
        let mut probes = 0;
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_pos(hole as int, 0, e, n);
            lemma_nxt(hole as int, e, n);
            assert(sub(s1, self.slots@, n, 0)) by {
                assert forall|i: int| 0 <= i < n && occ(s1, i) && s1[i].addr != 0
                    implies exists|m: int| 0 <= m < n && occ(self.slots@, m) && #[trigger] self.slots@[m] == s1[i] by {
                    assert(self.slots@ == s1);
                    assert(self.slots@[i] == s1[i]);
                }
            }
        }
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                N >= 4, n == N as int, hole < N, j < N, probes <= N,
                base(self.slots@, n), self.len == cnt(self.slots@, n),
                0 <= e < n, !occ(self.slots@, e), e != hole as int,
                !occ(self.slots@, hole as int), hole != j,
                forall|x: int| 0 < x < dist(hole as int, j as int, n)
                    ==> occ(self.slots@, #[trigger] pos(hole as int, x, n)),
                probe_ex(self.slots@, n, hole as int, j as int),
                probes + dist(j as int, e, n) < n,
                sub(s1, self.slots@, n, 0), sub(self.slots@, s1, n, 0),
                s1.len() == n, forall|i: int| 0 <= i < n && occ(s1, i) ==> s1[i].addr != key,
            decreases dist(j as int, e, n),
        ))]
        while probes < N && self.slots[j].addr != 0 {
            let h = Self::home(self.slots[j].addr);
            // Move `j` into the hole unless its home lies cyclically in
            // (hole, j], where it is still reachable.
            let reachable = if hole <= j {
                hole < h && h <= j
            } else {
                hole < h || h <= j
            };
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost s = self.slots@; }
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_nxt(j as int, e, n);
                lemma_pos(hole as int, 0, j as int, n);
                lemma_pos(hole as int, 0, e, n);
                // `e` is empty, so it is not strictly between hole and j:
                // the slot after j is not the hole.
                if nxt(j as int, n) == hole as int {
                    let x = dist(hole as int, e, n);
                    lemma_pos(hole as int, x, e, n);
                    assert(occ(s, pos(hole as int, x, n)));
                }
            }
            if !reachable {
                #[cfg(verus_keep_ghost)]
                proof! { lemma_move(s, n, hole as int, j as int); }
                self.slots[hole] = self.slots[j];
                self.slots[j] = Slot { addr: 0, count: 0 };
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(self.slots@ == s.update(hole as int, s[j as int]).update(j as int, Slot { addr: 0, count: 0 }));
                    lemma_sub_trans(s1, s, self.slots@, n, 0);
                    lemma_sub_trans(self.slots@, s, s1, n, 0);
                    lemma_pos(j as int, 0, nxt(j as int, n), n);
                }
                hole = j;
            } else {
                #[cfg(verus_keep_ghost)]
                proof! {
                    lemma_keep(s, n, hole as int, j as int);
                    assert forall|x: int| 0 < x < dist(hole as int, nxt(j as int, n), n)
                        implies occ(s, #[trigger] pos(hole as int, x, n)) by {
                        if x == dist(hole as int, j as int, n) { lemma_pos(hole as int, x, j as int, n); }
                    }
                }
            }
            j = Self::next(j);
            probes += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let t = self.slots@;
            lemma_exit(t, n, hole as int, j as int);
            assert(wf(t, n));
            assert forall|k: int| 0 <= k < n && occ(t, k) implies t[k].addr != key by {
                let m = choose|m: int| 0 <= m < n && occ(s1, m) && #[trigger] s1[m] == t[k];
            }
            lemma_lookup_absent(t, n, key);
            lemma_sub_trans(s0, s1, t, n, key);
            lemma_sub_trans(t, s1, s0, n, 0);
            lemma_same_map(s0, t, n, key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_never_wraps_or_revives() {
        assert_eq!(step(0, RefOp::Inc), Err(RefErr::Untracked));
        assert_eq!(step(0, RefOp::Dec), Err(RefErr::Untracked));
        assert_eq!(step(u32::MAX, RefOp::Inc), Err(RefErr::Saturated));
        assert_eq!(step(1, RefOp::Dec), Ok(RefStep::Free));
        assert_eq!(step(2, RefOp::Dec), Ok(RefStep::Keep(1)));
        assert_eq!(step(1, RefOp::Inc), Ok(RefStep::Keep(2)));
    }

    #[test]
    fn table_lifecycle_and_double_release() {
        let mut t = RefTable::<8>::new();
        assert!(t.register(0x1000));
        assert!(!t.register(0x1000));
        assert!(!t.register(0));
        assert_eq!(t.apply(0x1000, RefOp::Inc), Ok(RefStep::Keep(2)));
        assert_eq!(t.apply(0x1000, RefOp::Dec), Ok(RefStep::Keep(1)));
        assert_eq!(t.apply(0x1000, RefOp::Dec), Ok(RefStep::Free));
        assert_eq!(t.apply(0x1000, RefOp::Dec), Err(RefErr::Untracked));
        assert_eq!(t.apply(0x1000, RefOp::Inc), Err(RefErr::Untracked));
        assert_eq!(t.len(), 0);
    }

    #[test]
    fn load_limit_and_backward_shift_keep_every_key_reachable() {
        let mut t = RefTable::<16>::new();
        let mut live = std::vec::Vec::new();
        let mut a = 0x1000u64;
        while t.register(a) {
            live.push(a);
            a += 0x1000;
        }
        assert_eq!(live.len(), 12);
        // Remove in an interleaved order; every survivor must stay findable.
        for k in [3usize, 0, 7, 11, 5] {
            assert_eq!(t.apply(live[k], RefOp::Dec), Ok(RefStep::Free));
            live[k] = 0;
            for &x in live.iter().filter(|&&x| x != 0) {
                assert_eq!(t.count(x), 1, "lost {x:#x}");
            }
        }
        assert_eq!(t.len(), 7);
        assert!(t.register(0x100_0000));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// `step` for every count: never wraps or revives an untracked frame,
    /// Inc strictly increases, Dec strictly decreases, Free exactly at 1.
    #[kani::proof]
    fn prove_step_exact() {
        let c: u32 = kani::any();
        let op = if kani::any() { RefOp::Inc } else { RefOp::Dec };
        match (op, step(c, op)) {
            (_, Err(RefErr::Untracked)) => assert!(c == 0),
            (RefOp::Inc, Err(RefErr::Saturated)) => assert!(c == u32::MAX),
            (RefOp::Dec, Err(RefErr::Saturated)) => panic!("dec cannot saturate"),
            (RefOp::Inc, Ok(RefStep::Keep(n))) => assert!(c != 0 && n == c + 1),
            (RefOp::Inc, Ok(RefStep::Free)) => panic!("inc never frees"),
            (RefOp::Dec, Ok(RefStep::Keep(n))) => assert!(c > 1 && n == c - 1),
            (RefOp::Dec, Ok(RefStep::Free)) => assert!(c == 1),
        }
    }

    /// RefTable against a reference model over three distinct frames (among the
    /// first 16 pages, which by pigeonhole forces home-slot collisions in the
    /// 4-slot table) under any 4-op mix of register/Inc/Dec:
    /// counts always match the model, `Free` is returned exactly when the
    /// model's last reference goes (never while count > 0, never twice), an
    /// untracked frame is always refused, and every live key stays findable
    /// across backward-shift deletion.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_ref_table_matches_model() {
        let mut t = RefTable::<CAPACITY>::new();
        let addrs: [u64; 3] = [kani::any(), kani::any(), kani::any()];
        for a in addrs {
            kani::assume(a != 0 && a % 4096 == 0 && (a >> 12) < 16);
        }
        kani::assume(addrs[0] != addrs[1] && addrs[1] != addrs[2] && addrs[0] != addrs[2]);
        let mut model = [0u32; 3];
        // 4 ops reach: register two colliding keys, free one (backward shift),
        // then touch the survivor.
        for _ in 0..4 {
            let k = (kani::any::<u8>() % 3) as usize;
            match kani::any::<u8>() % 3 {
                0 => {
                    let live = model.iter().filter(|&&c| c > 0).count();
                    let ok = t.register(addrs[k]);
                    // Load limit for N=4 is 3 live entries.
                    assert_eq!(ok, model[k] == 0 && live < CAPACITY - CAPACITY / 4);
                    if ok {
                        model[k] = 1;
                    }
                }
                1 => {
                    let r = t.apply(addrs[k], RefOp::Inc);
                    if model[k] == 0 {
                        assert_eq!(r, Err(RefErr::Untracked));
                    } else {
                        model[k] += 1;
                        assert_eq!(r, Ok(RefStep::Keep(model[k])));
                    }
                }
                _ => {
                    let r = t.apply(addrs[k], RefOp::Dec);
                    match model[k] {
                        0 => assert_eq!(r, Err(RefErr::Untracked)),
                        1 => {
                            assert_eq!(r, Ok(RefStep::Free));
                            model[k] = 0;
                        }
                        c => {
                            model[k] = c - 1;
                            assert_eq!(r, Ok(RefStep::Keep(model[k])));
                        }
                    }
                }
            }
            for j in 0..3 {
                assert_eq!(t.count(addrs[j]), model[j]);
            }
            assert_eq!(t.len(), model.iter().filter(|&&c| c > 0).count());
        }
    }
}
