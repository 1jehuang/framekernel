//! Per-tenant cgroup `memory` charge ledger (K-e2): which charge domain
//! (tenant cgroup) owns each charged frame, and each domain's usage.
//!
//! The owner map has one byte per frame (same indexing as the frame
//! bitmap): `0` = uncharged, `d` in `1..DOMAINS` = charged to domain `d`.
//! `counts[d]` is domain `d`'s `memory.current`, `limits[d]` its effective
//! `memory.max` (the tenant's own value capped by the control-plane quota).
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/charge_domain.rs`).
//!
//! Proved (unbounded, any map size): [`charge_owned`] and [`uncharge_owned`]
//! keep `counts[d] == cnt(owner, d)` for every domain (`inv`): each
//! domain's memory.current is exactly its charged resident frames, and a
//! frame is charged to at most one domain. A charge is admitted only while
//! the charging domain is below its own limit, and only that domain's
//! count moves: one tenant's charge can never consume another tenant's
//! `memory.max` nor push any other domain's usage. `lemma_sum_domains`:
//! the sum of all domain counts equals the number of charged frames.
//! Both operations prove the exact root usage delta, including zero for
//! rejected charges, duplicate charges and repeated frees.
//! A free uncharges the domain recorded in the map (the one that was
//! charged), never the domain of whoever happens to run the free.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Charge domains (domain 0 means "uncharged").
#[cfg(not(verus_keep_ghost))]
pub const DOMAINS: usize = 64;
#[cfg(verus_keep_ghost)]
verus! {
pub const DOMAINS: usize = 64;
}

/// Charge frame `i` to domain `d`: `true` iff it is now charged (to `d`,
/// or already to some domain, in which case nothing changes). A new charge
/// is admitted only while `counts[d] < limits[d]`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        i < old(owner)@.len(),
        1 <= d < DOMAINS,
        old(counts)@.len() == DOMAINS,
        limits@.len() == DOMAINS,
        inv(old(owner)@, old(counts)@),
    ensures
        inv(final(owner)@, final(counts)@),
        sum(final(counts)@, DOMAINS as int) == sum(old(counts)@, DOMAINS as int)
            + if r && old(owner)@[i as int] == 0 { 1nat } else { 0nat },
        r == (old(owner)@[i as int] != 0 || old(counts)@[d as int] < limits@[d as int]),
        r ==> final(owner)@[i as int] != 0,
        !r || old(owner)@[i as int] != 0 ==>
            final(owner)@ == old(owner)@ && final(counts)@ == old(counts)@,
        r && old(owner)@[i as int] == 0 ==>
            final(owner)@ == old(owner)@.update(i as int, d)
            && final(counts)@ == old(counts)@.update(d as int, (old(counts)@[d as int] + 1) as u64)
            && final(counts)@[d as int] <= limits@[d as int],
))]
pub(crate) fn charge_owned(
    owner: &mut [u8],
    counts: &mut [u64],
    limits: &[u64],
    i: usize,
    d: u8,
) -> bool {
    if owner[i] != 0 {
        return true;
    }
    let c = counts[d as usize];
    if c >= limits[d as usize] {
        return false;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_cnt_update(old(owner)@, i as int, d);
    }
    owner[i] = d;
    counts[d as usize] = c + 1;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_sum_update(old(counts)@, d as int, final(counts)@[d as int], DOMAINS as int);
        assert forall|e: int| 1 <= e < DOMAINS implies
            #[trigger] final(counts)@[e] == cnt(final(owner)@, e as u8) by {
            lemma_cnt_update(old(owner)@, i as int, e as u8);
        }
        assert forall|j: int| 0 <= j < final(owner)@.len() implies
            #[trigger] final(owner)@[j] < DOMAINS by {}
    }
    true
}

/// Uncharge frame `i` from the domain that owns it. Returns that domain
/// (`0` if the frame was not charged; then nothing changes).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        i < old(owner)@.len(),
        old(counts)@.len() == DOMAINS,
        inv(old(owner)@, old(counts)@),
    ensures
        inv(final(owner)@, final(counts)@),
        sum(final(counts)@, DOMAINS as int) + (if r != 0 { 1nat } else { 0nat })
            == sum(old(counts)@, DOMAINS as int),
        r == old(owner)@[i as int],
        final(owner)@ == old(owner)@.update(i as int, 0u8),
        r == 0 ==> final(counts)@ == old(counts)@,
        r != 0 ==> final(counts)@ == old(counts)@.update(r as int, (old(counts)@[r as int] - 1) as u64),
))]
pub(crate) fn uncharge_owned(owner: &mut [u8], counts: &mut [u64], i: usize) -> u8 {
    let d = owner[i];
    if d == 0 {
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(old(owner)@.update(i as int, 0u8) =~= old(owner)@);
        }
        return 0;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_cnt_update(old(owner)@, i as int, 0u8);
        lemma_cnt_update(old(owner)@, i as int, d);
        assert(old(owner)@[i as int] < DOMAINS);
        let e = d as int;
        assert(counts@[e] == cnt(old(owner)@, e as u8));
        assert(cnt(old(owner)@.update(i as int, 0u8), d) + 1 == cnt(old(owner)@, d));
        assert(counts@[d as int] >= 1);
    }
    owner[i] = 0;
    counts[d as usize] = counts[d as usize] - 1;
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_sum_update(old(counts)@, d as int, final(counts)@[d as int], DOMAINS as int);
        assert forall|e: int| 1 <= e < DOMAINS implies
            #[trigger] final(counts)@[e] == cnt(final(owner)@, e as u8) by {
            lemma_cnt_update(old(owner)@, i as int, e as u8);
        }
        assert forall|j: int| 0 <= j < final(owner)@.len() implies
            #[trigger] final(owner)@[j] < DOMAINS by {}
    }
    d
}

#[cfg(verus_keep_ghost)]
verus! {

/// Frames of `s` charged to domain `d`.
pub open spec fn cnt(s: Seq<u8>, d: u8) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        cnt(s.drop_last(), d) + if s.last() == d { 1nat } else { 0nat }
    }
}

/// Frames of `s` charged to any domain.
pub open spec fn charged(s: Seq<u8>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        charged(s.drop_last()) + if s.last() != 0 { 1nat } else { 0nat }
    }
}

/// The ledger invariant: every owner is a valid domain and each domain's
/// count is exactly its charged frames.
pub open spec fn inv(owner: Seq<u8>, counts: Seq<u64>) -> bool {
    &&& counts.len() == DOMAINS
    &&& forall|j: int| 0 <= j < owner.len() ==> #[trigger] owner[j] < DOMAINS
    &&& forall|e: int| 1 <= e < DOMAINS ==> #[trigger] counts[e] == cnt(owner, e as u8)
}

/// Sum of `counts[1..n]`.
pub open spec fn sum(counts: Seq<u64>, n: int) -> nat
    decreases n,
{
    if n <= 1 {
        0
    } else {
        sum(counts, n - 1) + counts[n - 1] as nat
    }
}

/// Cross-add to handle both charges and refunds without truncated subtraction.
proof fn lemma_sum_update(c: Seq<u64>, d: int, value: u64, n: int)
    requires 1 <= d < c.len(), 1 <= n <= c.len(),
    ensures sum(c.update(d, value), n) + c[d] == sum(c, n)
        + if d < n { value } else { c[d] },
    decreases n,
{
    if n > 1 {
        lemma_sum_update(c, d, value, n - 1);
    }
}

/// Sum over domains `1..n` of `cnt(s, d)`.
pub open spec fn sum_cnt(s: Seq<u8>, n: int) -> nat
    decreases n,
{
    if n <= 1 {
        0
    } else {
        sum_cnt(s, n - 1) + cnt(s, (n - 1) as u8)
    }
}

/// Replacing one owner moves one frame between domain counts.
pub proof fn lemma_cnt_update(s: Seq<u8>, i: int, x: u8)
    requires 0 <= i < s.len(),
    ensures forall|d: u8| #[trigger] cnt(s.update(i, x), d)
        + (if s[i] == d { 1nat } else { 0nat })
        == cnt(s, d) + (if x == d { 1nat } else { 0nat }),
    decreases s.len(),
{
    let t = s.update(i, x);
    if i == s.len() - 1 {
        assert(t.drop_last() =~= s.drop_last());
    } else {
        assert(t.drop_last() =~= s.drop_last().update(i, x));
        lemma_cnt_update(s.drop_last(), i, x);
    }
    assert forall|d: u8| #[trigger] cnt(t, d) + (if s[i] == d { 1nat } else { 0nat })
        == cnt(s, d) + (if x == d { 1nat } else { 0nat }) by {
        if i != s.len() - 1 {
            assert(cnt(t.drop_last(), d) + (if s.drop_last()[i] == d { 1nat } else { 0nat })
                == cnt(s.drop_last(), d) + (if x == d { 1nat } else { 0nat }));
        }
    }
}

/// Adding one more domain column: one frame owned by `x` contributes 1 to
/// `sum_cnt` iff `x` is among domains `1..n`.
proof fn lemma_sum_cnt_step(s: Seq<u8>, n: int)
    requires s.len() > 0, 1 <= n <= 256,
    ensures sum_cnt(s, n) == sum_cnt(s.drop_last(), n)
        + if 1 <= s.last() < n { 1nat } else { 0nat },
    decreases n,
{
    if n > 1 {
        lemma_sum_cnt_step(s, n - 1);
    }
}

/// Every charged frame is counted in exactly one domain: the sum of the
/// domain counts is the number of charged frames (memory.current of the
/// root = sum of the tenants').
pub proof fn lemma_sum_domains(owner: Seq<u8>, counts: Seq<u64>)
    requires inv(owner, counts),
    ensures sum(counts, DOMAINS as int) == charged(owner),
{
    lemma_sum_eq(owner, counts, DOMAINS as int);
    lemma_sum_cnt_charged(owner);
}

proof fn lemma_sum_eq(owner: Seq<u8>, counts: Seq<u64>, n: int)
    requires inv(owner, counts), n <= DOMAINS,
    ensures sum(counts, n) == sum_cnt(owner, n),
    decreases n,
{
    if n > 1 {
        lemma_sum_eq(owner, counts, n - 1);
        assert(counts[n - 1] == cnt(owner, (n - 1) as u8));
    }
}

proof fn lemma_sum_cnt_charged(s: Seq<u8>)
    requires forall|j: int| 0 <= j < s.len() ==> #[trigger] s[j] < DOMAINS,
    ensures sum_cnt(s, DOMAINS as int) == charged(s),
    decreases s.len(),
{
    if s.len() == 0 {
        lemma_sum_cnt_empty(s, DOMAINS as int);
    } else {
        let p = s.drop_last();
        assert forall|j: int| 0 <= j < p.len() implies #[trigger] p[j] < DOMAINS by {
            assert(p[j] == s[j]);
        }
        lemma_sum_cnt_charged(p);
        lemma_sum_cnt_step(s, DOMAINS as int);
        assert(s.last() == s[s.len() - 1]);
    }
}

proof fn lemma_sum_cnt_empty(s: Seq<u8>, n: int)
    requires s.len() == 0,
    ensures sum_cnt(s, n) == 0,
    decreases n,
{
    if n > 1 {
        lemma_sum_cnt_empty(s, n - 1);
    }
}

/// A zeroed owner map with zero counts satisfies the invariant.
pub proof fn lemma_zero_ledger(n: nat)
    ensures inv(Seq::<u8>::new(n, |j: int| 0u8), Seq::<u64>::new(DOMAINS as nat, |j: int| 0u64)),
{
    let s = Seq::<u8>::new(n, |j: int| 0u8);
    let c = Seq::<u64>::new(DOMAINS as nat, |j: int| 0u64);
    assert forall|e: int| 1 <= e < DOMAINS implies
        #[trigger] c[e] == cnt(s, e as u8) by {
        lemma_cnt_zero(n, e as u8);
    }
}

proof fn lemma_cnt_zero(n: nat, d: u8)
    requires d != 0,
    ensures cnt(Seq::<u8>::new(n, |j: int| 0u8), d) == 0,
    decreases n,
{
    if n > 0 {
        let s = Seq::<u8>::new(n, |j: int| 0u8);
        assert(s.drop_last() =~= Seq::<u8>::new((n - 1) as nat, |j: int| 0u8));
        lemma_cnt_zero((n - 1) as nat, d);
    }
}

/// Isolation: a charge to domain `d` leaves every other domain's count
/// unchanged and refuses rather than exceed `limits[d]` (stated in the
/// `charge_owned` contract; restated here per foreign domain).
pub proof fn lemma_charge_isolated(c0: Seq<u64>, c1: Seq<u64>, d: int, e: int)
    requires
        c0.len() == DOMAINS, d != e, 0 <= e < DOMAINS, 0 <= d < DOMAINS,
        c1 == c0.update(d, (c0[d] + 1) as u64) || c1 == c0,
    ensures c1[e] == c0[e],
{
}

} // verus!
