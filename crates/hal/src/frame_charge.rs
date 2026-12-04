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

#[cfg(verus_keep_ghost)]
verus! {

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

} // verus!
