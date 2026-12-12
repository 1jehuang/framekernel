//! Software retirement state machine for a DMA-capable device (NVMe, ENA):
//! stop submission, account outstanding commands, wait for the reset ack,
//! invalidate the IOMMU, and only then unpin the device's frames.
//!
//! This exact file is compiled by rustc into `hal` (used by the NVMe `Drop`
//! in [`crate::nvme`]) and verified by Verus (`scripts/verify-verus.sh`,
//! crate root `crates/hal/verus/dev_retire.rs`).
//!
//! Hardware premises are explicit axioms, not proved (they are the device and
//! IOMMU contracts; real-hardware drain behaviour on AWS Nitro is out of scope
//! for the proof and recorded in docs/PROOF-COVERAGE.md):
//! - H1 ([`device_may_dma`]): once the controller acknowledges reset
//!   (NVMe `CSTS.RDY=0` after `CC.EN=0`, ENA `DEV_STS` reset done) it issues
//!   no further DMA and every in-flight request has completed or been
//!   dropped, so outstanding commands are void.
//! - H2 ([`translation_live`]): once the IOMMU reports invalidation complete
//!   (VT-d wait descriptor / AMD-Vi COMPLETION_WAIT) no cached translation of
//!   a revoked mapping survives.
//!
//! Proved for every state and event ([`step`]), from [`wf`]:
//! - no submission is accepted after `Stop` (outstanding never grows then);
//! - phases only advance, one adjacent step at a time, each by its own
//!   successful event, or fall into the absorbing `Stuck` on a failed reset
//!   or invalidation (frames then stay pinned forever);
//! - `Unpin` is accepted only when, under H1/H2, the device can no longer
//!   reach any of its frames, no command is outstanding, and the IOMMU
//!   holds no translation ([`unpin_safe`]); with [`run`] over any event
//!   trace, reaching `Unpinned` implies the trace contained `Stop`, then a
//!   successful reset ack, then a successful invalidation, in that order.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Retirement phase, in order of progress (`Stuck` is terminal).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Phase {
    /// Submitting commands.
    Live,
    /// Submission closed; outstanding commands still accounted.
    Stopped,
    /// Reset acknowledged by the device (H1: no further DMA).
    Reset,
    /// IOMMU mappings revoked and invalidation completed (H2).
    Invalidated,
    /// Frames returned to the allocator.
    Unpinned,
    /// Reset or invalidation failed: retain every frame and pin forever.
    Stuck,
}

/// Retirement state of one device.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct Retire {
    pub phase: Phase,
    /// Commands submitted to the device and not yet completed.
    pub outstanding: u32,
}

/// Retirement event.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Ev {
    Submit,
    Complete,
    Stop,
    /// Reset handshake finished; `ok`: the device acknowledged in time.
    ResetAck {
        ok: bool,
    },
    /// IOMMU revocation; `ok`: invalidation completion observed.
    Invalidate {
        ok: bool,
    },
    Unpin,
}

impl Retire {
    /// A live device with nothing outstanding.
    pub const LIVE: Self = Self {
        phase: Phase::Live,
        outstanding: 0,
    };
}

#[cfg(verus_keep_ghost)]
verus! {

/// Progress rank of a non-stuck phase.
pub open spec fn rank(p: Phase) -> int {
    match p {
        Phase::Live => 0,
        Phase::Stopped => 1,
        Phase::Reset => 2,
        Phase::Invalidated => 3,
        Phase::Unpinned => 4,
        Phase::Stuck => 5,
    }
}

/// AXIOM H1 (hardware premise): the device may still issue DMA until it has
/// acknowledged reset; a stuck device is assumed live forever.
pub open spec fn device_may_dma(s: Retire) -> bool {
    match s.phase {
        Phase::Live | Phase::Stopped | Phase::Stuck => true,
        _ => false,
    }
}

/// AXIOM H2 (hardware premise): a translation (PTE or IOTLB entry) may exist
/// until invalidation completion was observed.
pub open spec fn translation_live(s: Retire) -> bool {
    match s.phase {
        Phase::Invalidated | Phase::Unpinned => false,
        _ => true,
    }
}

/// Unpinning is safe: nothing can reach the frames any more.
pub open spec fn unpin_safe(s: Retire) -> bool {
    !device_may_dma(s) && !translation_live(s) && s.outstanding == 0
}

/// State invariant: after the reset ack nothing is outstanding (H1).
pub open spec fn wf(s: Retire) -> bool {
    rank(s.phase) >= 2 && s.phase != Phase::Stuck ==> s.outstanding == 0
}

/// The designated event that advances `from` by one phase.
pub open spec fn advances(from: Phase, e: Ev) -> bool {
    match from {
        Phase::Live => e == Ev::Stop,
        Phase::Stopped => e == (Ev::ResetAck { ok: true }),
        Phase::Reset => e == (Ev::Invalidate { ok: true }),
        Phase::Invalidated => e == Ev::Unpin,
        _ => false,
    }
}

/// Spec mirror of [`step`] (the exec fn is proved equal to it).
pub open spec fn step_spec(s: Retire, e: Ev) -> Retire {
    match (s.phase, e) {
        (Phase::Live, Ev::Submit) => if s.outstanding < u32::MAX {
            Retire { outstanding: (s.outstanding + 1) as u32, ..s } } else { s },
        (Phase::Live, Ev::Complete) | (Phase::Stopped, Ev::Complete) => if s.outstanding > 0 {
            Retire { outstanding: (s.outstanding - 1) as u32, ..s } } else { s },
        (Phase::Live, Ev::Stop) => Retire { phase: Phase::Stopped, ..s },
        (Phase::Stopped, Ev::ResetAck { ok }) =>
            if ok { Retire { phase: Phase::Reset, outstanding: 0 } }
            else { Retire { phase: Phase::Stuck, ..s } },
        (Phase::Reset, Ev::Invalidate { ok }) =>
            if ok { Retire { phase: Phase::Invalidated, ..s } }
            else { Retire { phase: Phase::Stuck, ..s } },
        (Phase::Invalidated, Ev::Unpin) => if s.outstanding == 0 {
            Retire { phase: Phase::Unpinned, ..s } } else { s },
        _ => s,
    }
}

/// Final state after running `t` from `s`.
pub open spec fn run(s: Retire, t: Seq<Ev>) -> Retire
    decreases t.len(),
{
    if t.len() == 0 { s } else { run(step_spec(s, t[0]), t.drop_first()) }
}

/// Per-step safety properties of a transition `s --e--> n`.
pub open spec fn step_props(s: Retire, e: Ev, n: Retire) -> bool {
    &&& wf(s) ==> wf(n)
    &&& (e == Ev::Submit && n != s) ==> s.phase == Phase::Live
    &&& rank(s.phase) >= 1 ==> n.outstanding <= s.outstanding || n.phase == Phase::Stuck
    &&& s.phase == Phase::Stuck ==> n == s
    &&& n.phase == s.phase
        || (rank(n.phase) == rank(s.phase) + 1 && advances(s.phase, e) && n.phase != Phase::Stuck)
        || (n.phase == Phase::Stuck && (e == (Ev::ResetAck { ok: false }) || e == (Ev::Invalidate { ok: false })))
    &&& (n.phase == Phase::Unpinned && s.phase != Phase::Unpinned) ==> unpin_safe(s)
}

} // verus!

/// One retirement step. Refused events leave the state unchanged.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(n =>
    ensures n == step_spec(s, e), step_props(s, e, n),
))]
pub const fn step(s: Retire, e: Ev) -> Retire {
    match (s.phase, e) {
        (Phase::Live, Ev::Submit) if s.outstanding < u32::MAX => Retire {
            outstanding: s.outstanding + 1,
            ..s
        },
        (Phase::Live, Ev::Complete) if s.outstanding > 0 => Retire {
            outstanding: s.outstanding - 1,
            ..s
        },
        (Phase::Stopped, Ev::Complete) if s.outstanding > 0 => Retire {
            outstanding: s.outstanding - 1,
            ..s
        },
        (Phase::Live, Ev::Stop) => Retire {
            phase: Phase::Stopped,
            ..s
        },
        // H1: an acknowledged reset voids every outstanding command.
        (Phase::Stopped, Ev::ResetAck { ok: true }) => Retire {
            phase: Phase::Reset,
            outstanding: 0,
        },
        (Phase::Stopped, Ev::ResetAck { ok: false }) => Retire {
            phase: Phase::Stuck,
            ..s
        },
        (Phase::Reset, Ev::Invalidate { ok: true }) => Retire {
            phase: Phase::Invalidated,
            ..s
        },
        (Phase::Reset, Ev::Invalidate { ok: false }) => Retire {
            phase: Phase::Stuck,
            ..s
        },
        (Phase::Invalidated, Ev::Unpin) if s.outstanding == 0 => Retire {
            phase: Phase::Unpinned,
            ..s
        },
        _ => s,
    }
}

/// The device's frames may be revoked from the IOMMU (reset acknowledged).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (s.phase == Phase::Reset),
        r ==> (s.phase == Phase::Reset && !device_may_dma(s)),
))]
pub const fn may_invalidate(s: Retire) -> bool {
    matches!(s.phase, Phase::Reset)
}

#[cfg(verus_keep_ghost)]
verus! {

/// Every transition of the spec machine satisfies [`step_props`].
pub proof fn lemma_step_props(s: Retire, e: Ev)
    ensures step_props(s, e, step_spec(s, e)),
{
}

/// Trace theorem: from a live, well-formed device, any event trace that ends
/// `Unpinned` passed `Stop`, then a successful reset ack, then a successful
/// invalidation, in that order, and the reset reached a state where H1/H2
/// guarantee nothing reaches the frames.
pub proof fn trace_order(s: Retire, t: Seq<Ev>)
    requires wf(s), s.phase == Phase::Live,
    ensures
        run(s, t).phase == Phase::Unpinned ==> exists|i: int, j: int, k: int|
            0 <= i < j < k < t.len() && t[i] == Ev::Stop
            && t[j] == (Ev::ResetAck { ok: true }) && t[k] == (Ev::Invalidate { ok: true }),
{
    lemma_progress(s, t, 0);
}

/// Generalized trace lemma: reaching `Unpinned` from rank `r` requires each
/// designated advancing event of the ranks `r..4` in order.
proof fn lemma_progress(s: Retire, t: Seq<Ev>, r: int)
    requires wf(s), rank(s.phase) == r, 0 <= r <= 3,
    ensures
        run(s, t).phase == Phase::Unpinned ==> {
            &&& (r <= 0 ==> exists|i: int, j: int, k: int| 0 <= i < j < k < t.len()
                && t[i] == Ev::Stop && t[j] == (Ev::ResetAck { ok: true })
                && t[k] == (Ev::Invalidate { ok: true }))
            &&& (r == 1 ==> exists|j: int, k: int| 0 <= j < k < t.len()
                && t[j] == (Ev::ResetAck { ok: true }) && t[k] == (Ev::Invalidate { ok: true }))
            &&& (r == 2 ==> exists|k: int| 0 <= k < t.len() && t[k] == (Ev::Invalidate { ok: true }))
        },
    decreases t.len(),
{
    if t.len() == 0 {
        return;
    }
    let n = step_spec(s, t[0]);
    let rest = t.drop_first();
    lemma_step_props(s, t[0]);
    assert(run(s, t) == run(n, rest));
    if run(s, t).phase != Phase::Unpinned {
        return;
    }
    if n.phase == Phase::Stuck {
        lemma_stuck(n, rest);
        return;
    }
    if n.phase == s.phase {
        lemma_progress(n, rest, r);
        if r <= 0 {
            let (i, j, k) = choose|i: int, j: int, k: int| 0 <= i < j < k < rest.len()
                && rest[i] == Ev::Stop && rest[j] == (Ev::ResetAck { ok: true })
                && rest[k] == (Ev::Invalidate { ok: true });
            assert(t[i + 1] == rest[i] && t[j + 1] == rest[j] && t[k + 1] == rest[k]);
        } else if r == 1 {
            let (j, k) = choose|j: int, k: int| 0 <= j < k < rest.len()
                && rest[j] == (Ev::ResetAck { ok: true }) && rest[k] == (Ev::Invalidate { ok: true });
            assert(t[j + 1] == rest[j] && t[k + 1] == rest[k]);
        } else if r == 2 {
            let k = choose|k: int| 0 <= k < rest.len() && rest[k] == (Ev::Invalidate { ok: true });
            assert(t[k + 1] == rest[k]);
        }
        return;
    }
    // Advanced by exactly the designated event.
    assert(advances(s.phase, t[0]));
    if r == 3 {
        return;
    }
    lemma_progress(n, rest, r + 1);
    if r == 0 {
        assert(t[0] == Ev::Stop);
        let (j, k) = choose|j: int, k: int| 0 <= j < k < rest.len()
            && rest[j] == (Ev::ResetAck { ok: true }) && rest[k] == (Ev::Invalidate { ok: true });
        assert(t[j + 1] == rest[j] && t[k + 1] == rest[k]);
        assert(0 < j + 1 < k + 1 < t.len());
    } else if r == 1 {
        let k = choose|k: int| 0 <= k < rest.len() && rest[k] == (Ev::Invalidate { ok: true });
        assert(t[k + 1] == rest[k]);
        assert(t[0] == (Ev::ResetAck { ok: true }));
    } else {
        assert(t[0] == (Ev::Invalidate { ok: true }));
    }
}

/// `Stuck` is absorbing: no trace from it unpins.
proof fn lemma_stuck(s: Retire, t: Seq<Ev>)
    requires s.phase == Phase::Stuck,
    ensures run(s, t) == s,
    decreases t.len(),
{
    if t.len() > 0 {
        lemma_step_props(s, t[0]);
        lemma_stuck(step_spec(s, t[0]), t.drop_first());
    }
}

} // verus!

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path_and_failures() {
        let mut s = step(Retire::LIVE, Ev::Submit);
        assert_eq!(s.outstanding, 1);
        s = step(s, Ev::Stop);
        assert_eq!(step(s, Ev::Submit), s, "no submit after stop");
        assert_eq!(step(s, Ev::Unpin), s, "no unpin before reset");
        let stuck = step(s, Ev::ResetAck { ok: false });
        assert_eq!(stuck.phase, Phase::Stuck);
        assert_eq!(step(stuck, Ev::Unpin), stuck);
        s = step(s, Ev::ResetAck { ok: true });
        assert!(may_invalidate(s) && s.outstanding == 0);
        assert_eq!(step(s, Ev::Invalidate { ok: false }).phase, Phase::Stuck);
        s = step(s, Ev::Invalidate { ok: true });
        assert_eq!(step(s, Ev::Unpin).phase, Phase::Unpinned);
    }
}
