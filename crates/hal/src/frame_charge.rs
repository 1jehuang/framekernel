//! Pure core of the cgroup `memory.max` frame charge (K-e): the counter
//! arithmetic of [`crate::mm::FrameAllocator::alloc_charged`] and of the
//! uncharge in `try_dealloc_frame`.
//!
//! This exact file is compiled by rustc into `hal` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/frame_charge.rs`).
//!
//! Proved (unbounded): [`admit`] grants a charge only while usage is below
//! the limit and then leaves usage at most the limit; a refused charge
//! changes nothing; [`release`] undoes exactly one charge. Over any
//! history of charges and releases under a fixed limit that starts at or
//! above usage, usage never exceeds the limit (`lemma_history_bounded`).
//! [`charge_bit`]/[`uncharge_bit`] (the charge-map update of both paths)
//! keep usage equal to the number of set charge-map bits (`total`): memory.current
//! is exactly the charged resident frames, a frame is counted at most once.
//! Both operations preserve every other frame’s charge, even in the same word.
//! Which frames are charged is enforced by construction: every frame a
//! tenant causes (leaf, page-table frame, user PML4 and its KPTI shadow,
//! fork tables) is taken through `mm::alloc_frame_charged`, and
//! `scripts/check-frame-mints.sh` fails on any new uncharged HAL site.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Try to charge one frame: `true` (usage incremented) iff `*used < limit`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (*old(used) < limit),
        r ==> *final(used) == *old(used) + 1 && *final(used) <= limit,
        !r ==> *final(used) == *old(used),
))]
pub(crate) fn admit(used: &mut u64, limit: u64) -> bool {
    if *used >= limit {
        return false;
    }
    *used += 1;
    true
}

/// Drop one charge.
#[cfg_attr(verus_keep_ghost, verus_spec(
    requires *old(used) > 0,
    ensures *final(used) == *old(used) - 1,
))]
pub(crate) fn release(used: &mut u64) {
    *used -= 1;
}

/// Charge the frame at charge-map `(word, shift)`: set its bit and count it
/// iff usage is below `limit`. A frame whose bit is already set stays charged
/// once (no second count). Keeps `used == total(cm)` (memory.current is the
/// number of charged frames) and never moves usage past `limit`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        word < old(cm)@.len(),
        shift < 64,
        *old(used) == total(old(cm)@),
    ensures
        *final(used) == total(final(cm)@),
        forall|i: int, b: u64| 0 <= i < old(cm)@.len() && b < 64 && (i != word || b != shift)
            ==> #[trigger] is_charged(final(cm)@, i, b) == is_charged(old(cm)@, i, b),
        r ==> is_charged(final(cm)@, word as int, shift),
        r == (is_charged(old(cm)@, word as int, shift) || *old(used) < limit),
        !r || is_charged(old(cm)@, word as int, shift) ==>
            final(cm)@ == old(cm)@ && *final(used) == *old(used),
        r && !is_charged(old(cm)@, word as int, shift) ==>
            final(cm)@ == old(cm)@.update(word as int, old(cm)@[word as int] | (1u64 << shift))
            && *final(used) == *old(used) + 1 && *final(used) <= limit,
))]
pub(crate) fn charge_bit(
    cm: &mut [u64],
    used: &mut u64,
    limit: u64,
    word: usize,
    shift: u64,
) -> bool {
    let w = cm[word];
    if (w >> shift) & 1 == 1 {
        return true;
    }
    if !admit(used, limit) {
        return false;
    }
    cm[word] = w | (1u64 << shift);
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((w >> shift) & 1 != 1 ==> (w >> shift) & 1 == 0) by (bit_vector);
        lemma_pc_set(w, shift);
        lemma_total_update(old(cm)@, word as int, w | (1u64 << shift));
        lemma_set_is_charged(w, shift);
        assert forall|b: u64| b < 64 && b != shift implies
            #[trigger] is_charged(cm@, word as int, b) == is_charged(old(cm)@, word as int, b) by {
            assert(b < 64 && shift < 64 && b != shift ==>
                ((w | (1u64 << shift)) >> b) & 1 == (w >> b) & 1) by (bit_vector);
        }
    }
    true
}

/// Uncharge the frame at `(word, shift)` if it is charged: clear its bit and
/// drop one charge. Returns whether it was charged. Keeps `used == total(cm)`.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        word < old(cm)@.len(),
        shift < 64,
        *old(used) == total(old(cm)@),
    ensures
        *final(used) == total(final(cm)@),
        forall|i: int, b: u64| 0 <= i < old(cm)@.len() && b < 64 && (i != word || b != shift)
            ==> #[trigger] is_charged(final(cm)@, i, b) == is_charged(old(cm)@, i, b),
        r == is_charged(old(cm)@, word as int, shift),
        !is_charged(final(cm)@, word as int, shift),
        !r ==> final(cm)@ == old(cm)@ && *final(used) == *old(used),
        r ==> final(cm)@ == old(cm)@.update(word as int, old(cm)@[word as int] & !(1u64 << shift))
            && *final(used) == *old(used) - 1,
))]
pub(crate) fn uncharge_bit(cm: &mut [u64], used: &mut u64, word: usize, shift: u64) -> bool {
    let w = cm[word];
    if (w >> shift) & 1 == 0 {
        return false;
    }
    let c = w & !(1u64 << shift);
    cm[word] = c;
    #[cfg(verus_keep_ghost)]
    proof! {
        assert((w >> shift) & 1 != 0 ==> (w >> shift) & 1 == 1) by (bit_vector);
        lemma_clear_parts(w, shift);
        assert forall|b: u64| b < 64 && b != shift implies
            #[trigger] is_charged(cm@, word as int, b) == is_charged(old(cm)@, word as int, b) by {
            assert(b < 64 && shift < 64 && b != shift ==>
                ((w & !(1u64 << shift)) >> b) & 1 == (w >> b) & 1) by (bit_vector);
        }
        lemma_pc_set(c, shift);
        lemma_total_update(old(cm)@, word as int, c);
        assert(old(cm)@[word as int] == w);
        assert(total(old(cm)@) >= 1);
    }
    release(used);
    true
}

#[cfg(verus_keep_ghost)]
verus! {

/// Number of set bits of `w`.
pub open spec fn pc(w: u64) -> nat
    decreases w,
{
    if w == 0 {
        0
    } else {
        proof { lemma_shr_lt(w); }
        ((w & 1) as nat) + pc(w >> 1)
    }
}

pub proof fn lemma_shr_lt(w: u64)
    requires w != 0,
    ensures w >> 1u64 < w,
{
    assert(w != 0 ==> w >> 1u64 < w) by (bit_vector);
}

/// Charged frames in a charge map: the sum of its words' set bits.
pub open spec fn total(s: Seq<u64>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        total(s.drop_last()) + pc(s.last())
    }
}

pub open spec fn is_charged(s: Seq<u64>, word: int, shift: u64) -> bool {
    0 <= word < s.len() && (s[word] >> shift) & 1 == 1
}

proof fn lemma_pc_unfold(w: u64)
    ensures pc(w) == ((w & 1) as nat) + pc(w >> 1),
{
    if w == 0 {
        assert(0u64 & 1 == 0 && 0u64 >> 1 == 0) by (bit_vector);
    }
}

/// Setting a clear bit adds exactly one.
proof fn lemma_pc_set(w: u64, k: u64)
    requires k < 64, (w >> k) & 1 == 0,
    ensures pc(w | (1u64 << k)) == pc(w) + 1,
    decreases k,
{
    let v = w | (1u64 << k);
    lemma_pc_unfold(v);
    lemma_pc_unfold(w);
    if k == 0 {
        assert((w >> 0u64) & 1 == 0 ==> (w | (1u64 << 0u64)) & 1 == 1
            && (w | (1u64 << 0u64)) >> 1 == w >> 1 && w & 1 == 0) by (bit_vector);
    } else {
        assert(0 < k && k < 64 && (w >> k) & 1 == 0 ==>
            (w | (1u64 << k)) & 1 == w & 1
            && (w | (1u64 << k)) >> 1 == (w >> 1) | (1u64 << ((k - 1) as u64))
            && ((w >> 1) >> ((k - 1) as u64)) & 1 == 0) by (bit_vector);
        lemma_pc_set(w >> 1, (k - 1) as u64);
    }
}

proof fn lemma_set_is_charged(w: u64, k: u64)
    requires k < 64,
    ensures ((w | (1u64 << k)) >> k) & 1 == 1,
{
    assert(k < 64 ==> ((w | (1u64 << k)) >> k) & 1 == 1) by (bit_vector);
}

proof fn lemma_clear_parts(w: u64, k: u64)
    requires k < 64, (w >> k) & 1 == 1,
    ensures
        ((w & !(1u64 << k)) >> k) & 1 == 0,
        (w & !(1u64 << k)) | (1u64 << k) == w,
{
    assert(k < 64 ==> ((w & !(1u64 << k)) >> k) & 1 == 0) by (bit_vector);
    assert(k < 64 && (w >> k) & 1 == 1 ==> (w & !(1u64 << k)) | (1u64 << k) == w)
        by (bit_vector);
}

/// Replacing one word changes the total by the difference of its bits.
proof fn lemma_total_update(s: Seq<u64>, i: int, x: u64)
    requires 0 <= i < s.len(),
    ensures total(s.update(i, x)) + pc(s[i]) == total(s) + pc(x),
    decreases s.len(),
{
    let t = s.update(i, x);
    if i == s.len() - 1 {
        assert(t.drop_last() =~= s.drop_last());
    } else {
        assert(t.drop_last() =~= s.drop_last().update(i, x));
        lemma_total_update(s.drop_last(), i, x);
    }
}

/// The charge-map invariant over any history: starting from a zeroed map
/// (`enable_charge`) with zero usage, every `charge_bit`/`uncharge_bit`
/// keeps `used == total(cm)` (memory.current counts exactly the charged
/// frames) and, while `used <= limit` holds initially, `used <= limit`.
pub proof fn lemma_zero_map(n: nat)
    ensures total(Seq::<u64>::new(n, |i: int| 0u64)) == 0,
    decreases n,
{
    if n > 0 {
        let s = Seq::<u64>::new(n, |i: int| 0u64);
        assert(s.drop_last() =~= Seq::<u64>::new((n - 1) as nat, |i: int| 0u64));
        lemma_zero_map((n - 1) as nat);
        assert(pc(0u64) == 0);
    }
}

/// One step of a charge history: a charge attempt or a release.
pub enum Step {
    Charge,
    Release,
}

/// Usage after `h` from `u` under `limit`, as `admit`/`release` compute it
/// (a release at zero usage cannot happen: no charged frame to free).
pub open spec fn run(u: nat, limit: nat, h: Seq<Step>) -> nat
    decreases h.len(),
{
    if h.len() == 0 {
        u
    } else {
        let u2 = match h[0] {
            Step::Charge => if u < limit { (u + 1) as nat } else { u },
            Step::Release => if u > 0 { (u - 1) as nat } else { u },
        };
        run(u2, limit, h.drop_first())
    }
}

/// Any history keeps usage within the limit.
pub proof fn lemma_history_bounded(u: nat, limit: nat, h: Seq<Step>)
    requires u <= limit,
    ensures run(u, limit, h) <= limit,
    decreases h.len(),
{
    if h.len() > 0 {
        let u2 = match h[0] {
            Step::Charge => if u < limit { (u + 1) as nat } else { u },
            Step::Release => if u > 0 { (u - 1) as nat } else { u },
        };
        lemma_history_bounded(u2, limit, h.drop_first());
    }
}

/// One step of a charge history racing `memory.max` writes: every
/// `FrameAllocator` charge, uncharge and `set_charge_limit` runs under the
/// frame-allocator lock, so any interleaving is some such sequence.
pub enum LStep {
    Charge,
    Release,
    SetLimit(nat),
}

/// `(usage, limit, cap)` after `h`, as `admit`/`release`/`set_charge_limit`
/// compute it. `cap` is ghost: the limit in force, raised to the usage at
/// the moment a limit write lowered the limit below it; only a limit write
/// changes it.
pub open spec fn run_l(u: nat, limit: nat, cap: nat, h: Seq<LStep>) -> (nat, nat, nat)
    decreases h.len(),
{
    if h.len() == 0 {
        (u, limit, cap)
    } else {
        let (u2, l2, c2) = match h[0] {
            LStep::Charge => (if u < limit { (u + 1) as nat } else { u }, limit, cap),
            LStep::Release => (if u > 0 { (u - 1) as nat } else { u }, limit, cap),
            LStep::SetLimit(x) => (u, x, if u >= x { u } else { x }),
        };
        run_l(u2, l2, c2, h.drop_first())
    }
}

/// Any history of charges, releases and limit changes: usage and limit stay
/// under `cap` (usage never exceeds `max(limit, usage when the limit was
/// set)`: writing `memory.max` below usage only blocks charges), and with no
/// limit write, usage within the limit stays within it.
pub proof fn lemma_history_limit_race(u: nat, limit: nat, cap: nat, h: Seq<LStep>)
    requires u <= cap, limit <= cap,
    ensures
        run_l(u, limit, cap, h).0 <= run_l(u, limit, cap, h).2,
        run_l(u, limit, cap, h).1 <= run_l(u, limit, cap, h).2,
        u <= limit && (forall|i: int| 0 <= i < h.len() ==> !(h[i] is SetLimit))
            ==> run_l(u, limit, cap, h).0 <= limit && run_l(u, limit, cap, h).1 == limit,
    decreases h.len(),
{
    if h.len() > 0 {
        let (u2, l2, c2) = match h[0] {
            LStep::Charge => (if limit > u { (u + 1) as nat } else { u }, limit, cap),
            LStep::Release => (if u > 0 { (u - 1) as nat } else { u }, limit, cap),
            LStep::SetLimit(y) => (u, y, if u >= y { u } else { y }),
        };
        lemma_history_limit_race(u2, l2, c2, h.drop_first());
        if forall|i: int| 0 <= i < h.len() ==> !(h[i] is SetLimit) {
            assert(!(h[0] is SetLimit));
            assert forall|i: int| 0 <= i < h.drop_first().len() implies !(h.drop_first()[i] is SetLimit) by {
                assert(h.drop_first()[i] == h[i + 1]);
            }
        }
    }
}

} // verus!
