//! Cross-tenant switch fence glue, Verus-verified on the production code
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/switch_fence.rs`).
//!
//! `mitigation_policy::switch_actions` decides *which* barriers a
//! `prev -> next` switch needs; this module is the step that *issues* them.
//! Hardware is abstracted as [`BarrierHw`] with a ghost log of executed
//! barriers, so Verus proves over the exact functions production runs
//! (`mitigation::enter_tenant` / `cross_tenant_barrier` call [`enter_on`] /
//! [`issue_on`] with the real `IA32_PRED_CMD` / `IA32_FLUSH_CMD` / `VERW`
//! implementation) that:
//!
//! * [`issue_on`] executes exactly the barriers the policy names, each once,
//!   in the order IBPB, L1D flush, VERW (VERW last: it also scrubs the
//!   buffers the earlier flushes may have filled);
//! * [`enter_on`] reports a switch iff `prev != next`, and then executes
//!   exactly `issue_on(switch_actions(prev, next, p))`, i.e. every policy
//!   barrier; for the same tenant it executes nothing. Replaying just this
//!   entry's log suffix matches `mitigation_policy::after` even for mixed
//!   residue owners, without crediting a scrub to an unissued barrier;
//! * `lemma_issued_clean`: replaying the executed barrier log against the
//!   residue model of `mitigation_policy` (BTB, CPU buffers, L1D) leaves every
//!   covered structure holding only `next`'s residue, so the induction of
//!   `mitigation_policy::lemma_entry` holds for the barriers *issued*, not
//!   only the ones decided.
//!
//! `scripts/verify-switch-barriers.py` checks that production has no other
//! route to the barrier primitives or the per-CPU fenced-tenant word.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use crate::mitigation_policy::{SwitchPolicy, switch_actions};
#[cfg(verus_keep_ghost)]
use crate::mitigation_policy::{actions, after, covered_clean, inv};

/// One hardware barrier.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Barrier {
    /// `IA32_PRED_CMD.IBPB` (branch predictors).
    Ibpb,
    /// `IA32_FLUSH_CMD.L1D_FLUSH` (L1 data cache).
    L1d,
    /// `VERW` (MDS/TAA CPU buffers).
    Verw,
}

/// The barrier primitives. Production: `mitigation::Hw` (the real MSR
/// writes / `VERW`); Verus sees only the ghost log each call appends to.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub trait BarrierHw {
    #[cfg(verus_keep_ghost)]
    verus! {
        uninterp spec fn log(&self) -> Seq<Barrier>;
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).log() == old(self).log().push(Barrier::Ibpb),
    ))]
    fn ibpb(&mut self);
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).log() == old(self).log().push(Barrier::L1d),
    ))]
    fn l1d(&mut self);
    #[cfg_attr(verus_keep_ghost, verus_spec(ensures
        final(self).log() == old(self).log().push(Barrier::Verw),
    ))]
    fn verw(&mut self);
}

#[cfg(verus_keep_ghost)]
verus! {

/// Barriers a policy action set executes, in issue order.
pub open spec fn seq_for(a: SwitchPolicy) -> Seq<Barrier> {
    let s1: Seq<Barrier> = if a.ibpb { seq![Barrier::Ibpb] } else { Seq::empty() };
    let s2: Seq<Barrier> = if a.l1d { s1.push(Barrier::L1d) } else { s1 };
    if a.verw { s2.push(Barrier::Verw) } else { s2 }
}

/// Residue owners (BTB, buffers, L1D) after the barriers of `s` ran while
/// `next` is being entered (each barrier hands its structure to `next`).
pub open spec fn apply(res: (u64, u64, u64), next: u64, s: Seq<Barrier>) -> (u64, u64, u64)
    decreases s.len(),
{
    if s.len() == 0 {
        res
    } else {
        let r = apply(res, next, s.drop_last());
        match s.last() {
            Barrier::Ibpb => (next, r.1, r.2),
            Barrier::L1d => (r.0, r.1, next),
            Barrier::Verw => (r.0, next, r.2),
        }
    }
}

/// The barriers *executed* for `prev -> next` clean every covered structure.
pub proof fn lemma_issued_clean(p: SwitchPolicy, prev: u64, res: (u64, u64, u64), next: u64)
    ensures
        apply(res, next, seq_for(actions(prev, next, p))) == after(res, next, actions(prev, next, p)),
        inv(prev, res) ==> covered_clean(p, apply(res, next, seq_for(actions(prev, next, p))), next),
{
    let a = actions(prev, next, p);
    let s1: Seq<Barrier> = if a.ibpb { seq![Barrier::Ibpb] } else { Seq::empty() };
    let s2: Seq<Barrier> = if a.l1d { s1.push(Barrier::L1d) } else { s1 };
    let s3 = seq_for(a);
    reveal_with_fuel(apply, 4);
    if a.ibpb {
        assert(s1.drop_last() =~= Seq::<Barrier>::empty());
    }
    if a.l1d {
        assert(s2.drop_last() =~= s1);
    }
    if a.verw {
        assert(s3.drop_last() =~= s2);
    }
    if prev == next {
        assert(s3 =~= Seq::<Barrier>::empty());
    }
}

/// VERW, when issued, is the last barrier.
pub proof fn lemma_verw_last(a: SwitchPolicy)
    ensures a.verw ==> seq_for(a).len() > 0 && seq_for(a).last() == Barrier::Verw,
{
}

} // verus!

/// Execute exactly the barriers `a` names: IBPB, L1D flush, then VERW.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ensures
    final(hw).log() == old(hw).log() + seq_for(a),
))]
pub fn issue_on<H: BarrierHw>(hw: &mut H, a: SwitchPolicy) {
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost l0 = hw.log(); }
    if a.ibpb {
        hw.ibpb();
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost l1 = hw.log(); }
    if a.l1d {
        hw.l1d();
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost l2 = hw.log(); }
    // Last: VERW also scrubs buffers the flushes above may have filled.
    if a.verw {
        hw.verw();
    }
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost s1: Seq<Barrier> = if a.ibpb { seq![Barrier::Ibpb] } else { Seq::empty() };
        let ghost s2: Seq<Barrier> = if a.l1d { s1.push(Barrier::L1d) } else { s1 };
        assert(l1 =~= l0 + s1);
        assert(l2 =~= l0 + s2);
        assert(hw.log() =~= l0 + seq_for(a));
    }
}

/// The calling CPU's fenced tenant was `prev` and is now `next`: issue the
/// policy's barriers iff they differ; returns whether it fenced.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
    r == (prev != next),
    final(hw).log() == old(hw).log() + seq_for(actions(prev, next, p)),
    r ==> seq_for(actions(prev, next, p)) == seq_for(p),
    forall|res: (u64, u64, u64)| #[trigger] apply(res, next, final(hw).log().skip(old(hw).log().len() as int))
        == after(res, next, actions(prev, next, p)),
))]
pub fn enter_on<H: BarrierHw>(hw: &mut H, prev: u64, next: u64, p: SwitchPolicy) -> bool {
    let a = switch_actions(prev, next, p);
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost start = hw.log().len() as int; }
    issue_on(hw, a);
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost issued = hw.log().skip(start);
        assert(issued =~= seq_for(a));
        assert forall|res: (u64, u64, u64)| #[trigger] apply(res, next, issued)
            == after(res, next, a) by {
            lemma_issued_clean(p, prev, res, next);
        }
    }
    prev != next
}
