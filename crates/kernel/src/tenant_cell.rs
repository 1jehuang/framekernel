//! One `(tenant, kind)` cell of `tenant_ledger::TenantLedger`: a single
//! atomic word packing `used` (low 32 bits) and `max` (high 32 bits). Every
//! write is one compare-and-swap that commits a pure step of the exact word
//! it replaces, so charges, releases, forced charges, destroys and limit
//! changes from any number of CPUs linearize.
//!
//! The same file runs in two worlds (atomics named through
//! `super::ledger_sync`):
//! * production (`tenant_ledger.rs`): `core` atomics, ghost blocks dropped;
//! * Verus (`crates/kernel/verus/tenant_cell.rs`, VerusSync, against
//!   `hal/src/sync_verus.rs`): the word owns the `word` and `log` tokens of
//!   [`tcell_sm`]. For ANY number of CPUs and ANY interleaving of
//!   [`Cell::commit`] calls (charge / release / set_max / destroy / forced):
//!   - the word always equals the sequential run of the committed ops
//!     ([`run_cell`]) from its initial value (linearizability);
//!   - `used <= cap` and `max <= cap`, where `cap` ([`cap_cell`]) is the
//!     limit in force, raised only to the usage at the moment a limit was
//!     lowered below it (Linux cgroup semantics) or by a forced charge:
//!     usage never exceeds `max(limit, usage when the limit was set)`;
//!   - a limited charge commits only when `used + n <= max` against the
//!     limit in force at its commit (a racing `set_max` makes the stale CAS
//!     fail and the retry sees the new limit);
//!   - while `used <= max`, charges, releases and destroys keep it
//!     ([`lemma_cell_within`]); only a limit change or a forced charge can
//!     leave usage above the limit, and then no charge commits until
//!     releases bring it back.
//!
//! Kani (`tenant_ledger::kani_tenant_ledger`) checks the same steps
//! bit-precisely; `concurrent_limit_change_keeps_usage_le_limit` exercises
//! the race on real threads.

#![allow(unexpected_cfgs)]

#[allow(unused_imports)]
use super::ledger_sync::{AtomicU64, Ordering, atomic_op, shim_const_fn};
#[cfg(verus_keep_ghost)]
use verus_state_machines_macros::tokenized_state_machine;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
const USED_MASK: u64 = 0xffff_ffff;

/// One committed operation on a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum CellOp {
    /// Limited charge: admitted iff `used + n <= max`.
    Charge(u32),
    /// Release; refused (accounting bug) rather than wrapping.
    Release(u32),
    /// New limit; usage untouched.
    SetMax(u32),
    /// Tenant teardown: usage to zero, limit kept.
    Destroy,
    /// Charge without the limit check (adoption), saturating.
    Forced(u32),
}

#[cfg(verus_keep_ghost)]
verus! {

/// `used` of a word.
pub open spec fn uw(w: u64) -> u32 {
    (w & 0xffff_ffffu64) as u32
}

/// `max` of a word.
pub open spec fn mw(w: u64) -> u32 {
    (w >> 32u64) as u32
}

pub open spec fn pk(u: u32, m: u32) -> u64 {
    ((m as u64) << 32u64) | (u as u64)
}

pub proof fn lemma_pack(u: u32, m: u32)
    ensures uw(pk(u, m)) == u, mw(pk(u, m)) == m,
{
    let w = pk(u, m);
    let uu = u as u64;
    let mm = m as u64;
    assert((((mm << 32u64) | uu) & 0xffff_ffffu64) == uu) by (bit_vector)
        requires uu <= 0xffff_ffffu64;
    assert((((mm << 32u64) | uu) >> 32u64) == mm) by (bit_vector)
        requires uu <= 0xffff_ffffu64, mm <= 0xffff_ffffu64;
}

pub proof fn lemma_unpack_fits(w: u64)
    ensures (w & 0xffff_ffffu64) <= 0xffff_ffffu64, (w >> 32u64) <= 0xffff_ffffu64,
{
    assert((w & 0xffff_ffffu64) <= 0xffff_ffffu64) by (bit_vector);
    assert((w >> 32u64) <= 0xffff_ffffu64) by (bit_vector);
}

/// The step every commit applies: `Some(new word)` or refused.
pub open spec fn step_spec(w: u64, op: CellOp) -> Option<u64> {
    let u = uw(w);
    let m = mw(w);
    match op {
        CellOp::Charge(n) => if u as int + n as int <= m as int {
            Some(pk((u + n) as u32, m))
        } else { None },
        CellOp::Release(n) => if n <= u { Some(pk((u - n) as u32, m)) } else { None },
        CellOp::SetMax(x) => Some(pk(u, x)),
        CellOp::Destroy => Some(pk(0, m)),
        CellOp::Forced(n) => Some(pk(
            if u as int + n as int <= u32::MAX as int { (u + n) as u32 } else { u32::MAX },
            m,
        )),
    }
}

/// Word after the committed ops `log` from `init` (refused ops: no-op).
pub open spec fn run_cell(init: u64, log: Seq<CellOp>) -> u64
    decreases log.len(),
{
    if log.len() == 0 {
        init
    } else {
        let w = run_cell(init, log.drop_last());
        match step_spec(w, log.last()) {
            Some(v) => v,
            None => w,
        }
    }
}

pub open spec fn max_nat(a: nat, b: nat) -> nat {
    if a >= b { a } else { b }
}

/// Usage bound after `log`: the limit in force, raised to the usage at a
/// limit change that lowered it below usage, or by a forced charge.
pub open spec fn cap_cell(init: u64, log: Seq<CellOp>) -> nat
    decreases log.len(),
{
    if log.len() == 0 {
        max_nat(uw(init) as nat, mw(init) as nat)
    } else {
        let p = log.drop_last();
        match log.last() {
            CellOp::SetMax(x) => max_nat(x as nat, uw(run_cell(init, p)) as nat),
            CellOp::Forced(_) => max_nat(cap_cell(init, p), uw(run_cell(init, log)) as nat),
            _ => cap_cell(init, p),
        }
    }
}

/// Any history of committed ops, in any interleaving: usage and limit
/// stay under `cap_cell`, and a limit set at or above usage is `cap`
/// itself until the next limit change or forced charge.
pub proof fn lemma_cell_bound(init: u64, log: Seq<CellOp>)
    ensures
        uw(run_cell(init, log)) as nat <= cap_cell(init, log),
        mw(run_cell(init, log)) as nat <= cap_cell(init, log),
    decreases log.len(),
{
    if log.len() > 0 {
        let p = log.drop_last();
        lemma_cell_bound(init, p);
        let w = run_cell(init, p);
        lemma_unpack_fits(w);
        match log.last() {
            CellOp::Charge(n) => {
                if uw(w) as int + n as int <= mw(w) as int { lemma_pack((uw(w) + n) as u32, mw(w)); }
            },
            CellOp::Release(n) => { if n <= uw(w) { lemma_pack((uw(w) - n) as u32, mw(w)); } },
            CellOp::SetMax(x) => { lemma_pack(uw(w), x); },
            CellOp::Destroy => { lemma_pack(0, mw(w)); },
            CellOp::Forced(n) => {
                let v = if uw(w) as int + n as int <= u32::MAX as int { (uw(w) + n) as u32 } else { u32::MAX };
                lemma_pack(v, mw(w));
            },
        }
    }
}

/// From a word within its limit, a charge, release or destroy stays
/// within it, and a charge never commits from a word at or over its limit.
pub proof fn lemma_cell_within(w: u64, op: CellOp)
    ensures
        uw(w) <= mw(w) && (op is Charge || op is Release || op is Destroy)
            && step_spec(w, op) is Some ==> uw(step_spec(w, op)->0) <= mw(step_spec(w, op)->0),
        (match op { CellOp::Charge(n) => n > 0, _ => false }) && uw(w) >= mw(w)
            ==> step_spec(w, op) is None,
{
    match op {
        CellOp::Charge(n) => {
            if uw(w) as int + n as int <= mw(w) as int { lemma_pack((uw(w) + n) as u32, mw(w)); }
        },
        CellOp::Release(n) => { if n <= uw(w) { lemma_pack((uw(w) - n) as u32, mw(w)); } },
        CellOp::Destroy => { lemma_pack(0, mw(w)); },
        _ => {},
    }
}

/// Only explicit limit changes have authority over the quota, even across
/// forced adoption, destruction, and usage above a lowered limit.
pub open spec fn configured_max(initial: u32, log: Seq<CellOp>) -> u32
    decreases log.len(),
{
    if log.len() == 0 {
        initial
    } else {
        match log.last() {
            CellOp::SetMax(x) => x,
            _ => configured_max(initial, log.drop_last()),
        }
    }
}

tokenized_state_machine!{ tcell_sm {
    fields {
        /// Initial word.
        #[sharding(constant)] pub init: u64,
        /// Value of the cell atomic.
        #[sharding(variable)] pub word: u64,
        /// Every committed op, in commit order (the linearization).
        #[sharding(variable)] pub log: Seq<CellOp>,
    }

    #[invariant]
    pub fn inv_linear(&self) -> bool {
        self.word == run_cell(self.init, self.log)
    }

    #[invariant]
    pub fn inv_bound(&self) -> bool {
        &&& uw(self.word) as nat <= cap_cell(self.init, self.log)
        &&& mw(self.word) as nat <= cap_cell(self.init, self.log)
    }

    #[invariant]
    pub fn inv_configured_max(&self) -> bool {
        mw(self.word) == configured_max(mw(self.init), self.log)
    }

    init!{
        initialize(w: u64) {
            init init = w;
            init word = w;
            init log = Seq::empty();
        }
    }

    /// A successful CAS from `pre.word` committing `op`.
    transition!{
        commit(op: CellOp) {
            require step_spec(pre.word, op) is Some;
            update word = step_spec(pre.word, op)->0;
            update log = pre.log.push(op);
        }
    }

    #[inductive(initialize)]
    fn initialize_inductive(post: Self, w: u64) {
        lemma_unpack_fits(w);
    }

    #[inductive(commit)]
    fn commit_inductive(pre: Self, post: Self, op: CellOp) {
        assert(post.log.drop_last() =~= pre.log);
        lemma_cell_bound(post.init, post.log);
        assert(post.log.last() == op);
        let u = uw(pre.word);
        let m = mw(pre.word);
        match op {
            CellOp::Charge(n) => lemma_pack((u + n) as u32, m),
            CellOp::Release(n) => lemma_pack((u - n) as u32, m),
            CellOp::SetMax(x) => lemma_pack(u, x),
            CellOp::Destroy => lemma_pack(0, m),
            CellOp::Forced(n) => lemma_pack(
                if u as int + n as int <= u32::MAX as int { (u + n) as u32 } else { u32::MAX }, m,
            ),
        }
    }
}}

pub type CellG = (tcell_sm::word, tcell_sm::log);

struct_with_invariants!{
    pub struct Cell {
        w: AtomicU64<_, CellG, _>,
        inst: Tracked<tcell_sm::Instance>,
    }

    pub closed spec fn wf(&self) -> bool {
        invariant on w with (inst) is (v: u64, g: CellG) {
            &&& g.0.instance_id() == inst@.id() && g.0.value() == v
            &&& g.1.instance_id() == inst@.id()
        }
    }
}

impl Cell {
    pub closed spec fn sm(&self) -> tcell_sm::Instance {
        self.inst@
    }

    /// A cell holding `w`.
    pub fn new(w: u64) -> (r: Self)
        ensures r.wf(), r.sm().init() == w,
    {
        let tracked (Tracked(inst), Tracked(wt), Tracked(lt)) = tcell_sm::Instance::initialize(w);
        let tracked_inst: Tracked<tcell_sm::Instance> = Tracked(inst.clone());
        Cell { w: AtomicU64::new(Ghost(tracked_inst), w, Tracked((wt, lt))), inst: tracked_inst }
    }
}

} // verus!

#[cfg(not(verus_keep_ghost))]
pub struct Cell {
    w: AtomicU64,
}

#[cfg(not(verus_keep_ghost))]
impl Cell {
    shim_const_fn! {
    /// A cell holding `w`.
    pub fn new(w: u64) -> Self {
        Self { w: AtomicU64::new(w) }
    }
    }
}

/// Pack `(used, max)` into one word.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == pk(used, max)))]
pub const fn pack(used: u32, max: u32) -> u64 {
    ((max as u64) << 32) | used as u64
}

/// `(used, max)` of a packed word.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == (uw(w), mw(w))))]
pub const fn unpack(w: u64) -> (u32, u32) {
    #[cfg(verus_keep_ghost)]
    proof! { lemma_unpack_fits(w); }
    ((w & USED_MASK) as u32, (w >> 32) as u32)
}

/// Charge `n`: admitted iff `used + n <= max` (no overflow).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == step_spec(w, CellOp::Charge(n))))]
pub const fn charge_step(w: u64, n: u32) -> Option<u64> {
    let (u, m) = unpack(w);
    if n > m || u > m - n {
        None
    } else {
        Some(pack(u + n, m))
    }
}

/// Release `n`: refused (accounting bug) rather than wrapping.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == step_spec(w, CellOp::Release(n))))]
pub const fn release_step(w: u64, n: u32) -> Option<u64> {
    let (u, m) = unpack(w);
    if n > u { None } else { Some(pack(u - n, m)) }
}

/// Change the limit; usage is untouched (Linux cgroup semantics: lowering
/// below usage only blocks further charges).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures Some(r) == step_spec(w, CellOp::SetMax(max))))]
pub const fn set_max_step(w: u64, max: u32) -> u64 {
    pack(unpack(w).0, max)
}

/// Tenant destroy: release everything, keep the limit.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures Some(r) == step_spec(w, CellOp::Destroy)))]
pub const fn destroy_step(w: u64) -> u64 {
    pack(0, unpack(w).1)
}

/// Forced charge (adoption of existing objects): saturates, never wraps.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures Some(r) == step_spec(w, CellOp::Forced(n))))]
pub const fn forced_step(w: u64, n: u32) -> u64 {
    let (u, m) = unpack(w);
    pack(if n > u32::MAX - u { u32::MAX } else { u + n }, m)
}

/// The step of `op` on `w`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == step_spec(w, op)))]
pub const fn step(w: u64, op: CellOp) -> Option<u64> {
    match op {
        CellOp::Charge(n) => charge_step(w, n),
        CellOp::Release(n) => release_step(w, n),
        CellOp::SetMax(x) => Some(set_max_step(w, x)),
        CellOp::Destroy => Some(destroy_step(w)),
        CellOp::Forced(n) => Some(forced_step(w, n)),
    }
}

impl Cell {
    /// Current word (a racy snapshot).
    #[cfg_attr(verus_keep_ghost, verus_spec(requires self.wf()))]
    pub fn load(&self) -> u64 {
        // x86: plain MOV (TSO loads are acquire).
        atomic_op!(&self.w => load() @ Acquire; ghost g => {})
    }

    /// Commit `op`: `Ok(old)` after a CAS from `old` to `step(old, op)`,
    /// or `Err(cur)` with nothing written if `op` is refused at `cur`.
    /// A strong CAS: it retries only on a real concurrent change, so a
    /// single-threaded Kani harness never loops.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.wf()
        ensures
            match r {
                Ok(old) => step_spec(old, op) is Some,
                Err(cur) => step_spec(cur, op) is None,
            },
    ))]
    #[cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]
    pub fn commit(&self, op: CellOp) -> Result<u64, u64> {
        let mut cur = atomic_op!(&self.w => load() @ Acquire; ghost g => {});
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant self.wf()))]
        loop {
            let new = match step(cur, op) {
                Some(v) => v,
                None => return Err(cur),
            };
            // x86: `lock cmpxchg` (full barrier). Commits `new` only
            // against the exact `cur` it was computed from: a limit change
            // in between makes it fail and the retry sees the new limit.
            match atomic_op!(&self.w => compare_exchange(cur, new) @ AcqRel, Acquire;
            returning r; ghost g => {
                if r is Ok {
                    self.inst.borrow().commit(op, &mut g.0, &mut g.1);
                }
            }) {
                Ok(old) => return Ok(old),
                Err(now) => cur = now,
            }
        }
    }
}
