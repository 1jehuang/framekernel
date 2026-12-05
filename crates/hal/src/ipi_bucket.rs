//! Lock-free token bucket of the IPI rate quota (K-e). Shared verbatim with
//! `crates/modelcheck` (Loom, `tests/loom_ipi_bucket.rs`), so its atomics
//! come from `super::sync`. The arithmetic is the Verus-proved
//! [`crate::ipi_charge`]; this file only keeps the state in atomics:
//!
//! * a take is a CAS of `tokens` from `t` to the proved `take(t, 1)`;
//! * a refill claims periods with a CAS of `last` from `l` to the proved
//!   `mint(l, now)` (each elapsed period is claimed by exactly one caller),
//!   then adds them with a CAS of `tokens` to the proved `credit`.
//!
//! Verus (VerusSync, crate root `crates/hal/verus/ipi_bucket.rs`, this exact
//! file against the Verus world `sync_verus.rs`): for any number of CPUs
//! and any interleaving of [`Bucket::refill_at`] and [`Bucket::try_take`],
//! the ghost state machine [`bucket_sm`] (each atomic owns its tokens under
//! an atomic invariant; a refill in flight owns the `unspent` periods it
//! claimed but has not credited) keeps
//!
//! * conservation: granted + tokens + unspent + capped == start + minted,
//!   where `minted` is the number of whole periods claimed by CASes on
//!   `last` (so no claimed period is lost or credited twice);
//! * `last == last0 + minted * period <= hi`, `hi` the latest clock passed
//!   to a refill that claimed: hence IPIs granted <= start + (hi - last0) /
//!   period (`bucket_sm::lemma_granted_bound`);
//! * no lost refill: [`Bucket::refill_at`]`(now)` returns a persistent
//!   floor token `f` with `f + period > now` and `last >= f` forever, i.e.
//!   every whole period up to `now` has been claimed by someone before it
//!   returns (the race Loom found in 3c6b5c4: a loser of the `last` CAS
//!   gave up and its periods were never minted).
//!
//! Scope: [`Bucket::set`] reconfigures with plain stores and is outside the
//! concurrent proof (the proof is per configuration, from `Bucket::new`);
//! it runs only from the control plane (`ipi_quota::set_ipi_rate`).
//!
//! Loom checks the same code under the C11 model at small bounds.

use super::sync::{AtomicU64, Ordering, atomic_op, shim_const_fn};
use crate::ipi_charge::{credit, mint, take};
#[cfg(verus_keep_ghost)]
use verus_state_machines_macros::tokenized_state_machine;

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(not(verus_keep_ghost))]
pub struct Bucket {
    tokens: AtomicU64,
    burst: AtomicU64,
    period: AtomicU64,
    last: AtomicU64,
}

#[cfg(verus_keep_ghost)]
verus! {

tokenized_state_machine!{ bucket_sm {
    fields {
        #[sharding(constant)] pub burst: nat,
        #[sharding(constant)] pub period: nat,
        #[sharding(constant)] pub start: nat,
        #[sharding(constant)] pub last0: nat,
        /// Value of the `tokens` atomic.
        #[sharding(variable)] pub tokens: nat,
        /// Tokens handed out by successful takes (IPIs granted).
        #[sharding(variable)] pub granted: nat,
        /// Tokens dropped by the `burst` cap.
        #[sharding(variable)] pub capped: nat,
        /// Value of the `last` atomic.
        #[sharding(variable)] pub last: nat,
        /// Latest clock a claiming refill was called with.
        #[sharding(variable)] pub hi: nat,
        /// Whole periods claimed so far.
        #[sharding(variable)] pub minted: nat,
        /// Periods claimed by refills in flight, not yet credited.
        #[sharding(count)] pub unspent: nat,
        /// `last` values claimed by refills in flight (credit pending).
        #[sharding(set)] pub pending: Set<nat>,
        /// Lower bounds `last` has reached (persistent: `last` never drops).
        #[sharding(persistent_set)] pub floors: Set<nat>,
    }

    #[invariant]
    pub fn inv_conserve(&self) -> bool {
        self.granted + self.tokens + self.unspent + self.capped == self.start + self.minted
    }

    #[invariant]
    pub fn inv_last(&self) -> bool {
        &&& self.period > 0
        &&& self.last == self.last0 + self.minted * self.period
        &&& self.last0 <= self.hi
        &&& self.last <= self.hi
        &&& self.tokens <= self.burst
    }

    #[invariant]
    pub fn inv_floors(&self) -> bool {
        &&& forall|f: nat| self.floors.contains(f) ==> f <= self.last
        &&& forall|f: nat| self.pending.contains(f) ==> f <= self.last
    }

    init!{
        initialize(burst: nat, period: nat, start: nat, last0: nat) {
            require period > 0 && start <= burst;
            init burst = burst;
            init period = period;
            init start = start;
            init last0 = last0;
            init tokens = start;
            init granted = 0;
            init capped = 0;
            init last = last0;
            init hi = last0;
            init minted = 0;
            init unspent = 0;
            init pending = Set::empty();
            init floors = Set::empty();
        }
    }

    /// Read of `last` (initial load or failed CAS): it is a floor.
    transition!{
        observe(f: nat) {
            require f <= pre.last;
            add floors (union)= set { f };
        }
    }

    /// Successful CAS of `last` by `k` whole periods, `now` the refill clock.
    transition!{
        claim(k: nat, now: nat) {
            require k > 0;
            require pre.last + k * pre.period <= now;
            update last = pre.last + k * pre.period;
            update minted = pre.minted + k;
            update hi = if now > pre.hi { now } else { pre.hi };
            add unspent += (k);
            add pending += set { (pre.last + k * pre.period) as nat } by {
                assert(k * pre.period > 0) by (nonlinear_arith)
                    requires k > 0, pre.period > 0;
            };
        }
    }

    /// Successful CAS of `tokens`: credit the `k` periods this refill
    /// claimed (moving `last` to `nl`), capped at `burst`. Only now is `nl`
    /// a floor the refill may return: a claim never credited has none.
    transition!{
        credit(k: nat, nl: nat) {
            remove unspent -= (k);
            remove pending -= set { nl };
            add floors (union)= set { nl };
            let t = if pre.tokens + k >= pre.burst { pre.burst } else { pre.tokens + k };
            update tokens = t;
            update capped = (pre.capped + pre.tokens + k - t) as nat;
        }
    }

    /// Successful CAS of `tokens` down by one.
    transition!{
        take() {
            require pre.tokens >= 1;
            update tokens = (pre.tokens - 1) as nat;
            update granted = pre.granted + 1;
        }
    }

    #[inductive(initialize)]
    fn initialize_inductive(post: Self, burst: nat, period: nat, start: nat, last0: nat) {}

    #[inductive(observe)]
    fn observe_inductive(pre: Self, post: Self, f: nat) {}

    #[inductive(claim)]
    fn claim_inductive(pre: Self, post: Self, k: nat, now: nat) {
        assert(k * pre.period > 0) by (nonlinear_arith) requires k > 0, pre.period > 0;
        assert(pre.last0 + pre.minted * pre.period + k * pre.period
            == pre.last0 + (pre.minted + k) * pre.period) by (nonlinear_arith);
    }

    #[inductive(credit)]
    fn credit_inductive(pre: Self, post: Self, k: nat, nl: nat) {}

    #[inductive(take)]
    fn take_inductive(pre: Self, post: Self) {}

    /// Theorem: IPIs granted never exceed the starting tokens plus the
    /// whole periods between `last0` and the latest refill clock.
    pub proof fn lemma_granted_bound(s: Self)
        requires s.invariant(),
        ensures
            s.granted <= s.start + s.minted,
            s.last0 + s.minted * s.period <= s.hi,
    {}
}}

/// After `mint` from `l` at `now`: the new `last` is within one period
/// of `now` (every whole period is claimed).
pub proof fn lemma_mint_floor(l: int, now: int, p: int)
    requires p > 0, 0 <= l,
    ensures
        now <= l ==> now < l + p,
        now > l ==> now < l + ((now - l) / p) * p + p,
{
    if now > l {
        vstd::arithmetic::div_mod::lemma_fundamental_div_mod(now - l, p);
        vstd::arithmetic::div_mod::lemma_mod_bound(now - l, p);
        assert(((now - l) / p) * p == p * ((now - l) / p)) by (nonlinear_arith);
    }
}

pub type TokensG = (bucket_sm::tokens, bucket_sm::granted, bucket_sm::capped);
pub type LastG = (bucket_sm::last, bucket_sm::hi, bucket_sm::minted);

struct_with_invariants!{
    pub struct Bucket {
        tokens: AtomicU64<_, TokensG, _>,
        burst: AtomicU64<_, (), _>,
        period: AtomicU64<_, (), _>,
        last: AtomicU64<_, LastG, _>,
        inst: Tracked<bucket_sm::Instance>,
    }

    pub closed spec fn wf(&self) -> bool {
        invariant on tokens with (inst) is (v: u64, g: TokensG) {
            &&& g.0.instance_id() == inst@.id() && g.0.value() == v as nat
            &&& g.1.instance_id() == inst@.id()
            &&& g.2.instance_id() == inst@.id()
        }
        invariant on burst with (inst) is (v: u64, g: ()) {
            v as nat == inst@.burst()
        }
        invariant on period with (inst) is (v: u64, g: ()) {
            v as nat == inst@.period() && v > 0
        }
        invariant on last with (inst) is (v: u64, g: LastG) {
            &&& g.0.instance_id() == inst@.id() && g.0.value() == v as nat
            &&& g.1.instance_id() == inst@.id()
            &&& g.2.instance_id() == inst@.id()
        }
    }
}

impl Bucket {
    /// The ghost state machine instance this bucket's atomics belong to.
    pub closed spec fn sm(&self) -> bucket_sm::Instance {
        self.inst@
    }

    /// Bucket with `tokens` (at most `burst`), one more per `period` cycles
    /// from `now`: a fresh [`bucket_sm`] instance.
    pub fn new(tokens: u64, burst: u64, period: u64, now: u64) -> (r: Self)
        requires period > 0, tokens <= burst,
        ensures
            r.wf(),
            r.sm().burst() == burst, r.sm().period() == period,
            r.sm().start() == tokens, r.sm().last0() == now,
    {
        let tracked (Tracked(inst), Tracked(t), Tracked(g), Tracked(c), Tracked(l), Tracked(h),
            Tracked(m), Tracked(_u), Tracked(_p), Tracked(_f)) =
            bucket_sm::Instance::initialize(burst as nat, period as nat, tokens as nat, now as nat);
        let tracked_inst: Tracked<bucket_sm::Instance> = Tracked(inst.clone());
        Bucket {
            tokens: AtomicU64::new(Ghost(tracked_inst), tokens, Tracked((t, g, c))),
            burst: AtomicU64::new(Ghost(tracked_inst), burst, Tracked(())),
            period: AtomicU64::new(Ghost(tracked_inst), period, Tracked(())),
            last: AtomicU64::new(Ghost(tracked_inst), now, Tracked((l, h, m))),
            inst: tracked_inst,
        }
    }
}

} // verus!

impl Bucket {
    #[cfg(not(verus_keep_ghost))]
    shim_const_fn! {
    /// No limit: `burst` and `tokens` at `u64::MAX`.
    pub fn unlimited() -> Self {
        Self {
            tokens: AtomicU64::new(u64::MAX),
            burst: AtomicU64::new(u64::MAX),
            period: AtomicU64::new(1),
            last: AtomicU64::new(0),
        }
    }
    }

    /// Reset to `tokens` (clamped to `burst`), refilling one per `period`
    /// cycles from `now`. Control plane only (outside the Verus proof).
    #[cfg(not(verus_keep_ghost))]
    pub fn set(&self, tokens: u64, burst: u64, period: u64, now: u64) {
        self.period.store(period.max(1), Ordering::SeqCst);
        self.burst.store(burst, Ordering::SeqCst);
        self.last.store(now, Ordering::SeqCst);
        self.tokens.store(tokens.min(burst), Ordering::SeqCst);
    }

    /// Tokens left.
    #[cfg_attr(verus_keep_ghost, verus_spec(requires self.wf()))]
    pub fn tokens(&self) -> u64 {
        // x86: plain load (TSO loads are acquire).
        atomic_op!(&self.tokens => load() @ Acquire; ghost g => {})
    }

    /// Mint the whole periods elapsed by `now` (claimed by CAS on `last`).
    /// Verus: returns a floor `f` of `last` with `f + period > now`: every
    /// whole period up to `now` is claimed when this returns.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        with -> floor: Tracked<bucket_sm::floors>
        requires self.wf()
        ensures
            floor@.instance_id() == self.sm().id(),
            floor@.element() + self.sm().period() > now,
    ))]
    #[cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]
    pub fn refill_at(&self, now: u64) {
        // x86: plain loads. `period`/`burst` only change in `set`.
        let period = atomic_op!(&self.period => load() @ Acquire;
            returning v; ghost g => { assert(v > 0); });
        let burst = atomic_op!(&self.burst => load() @ Acquire; ghost g => {});
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked mut fl: Option<bucket_sm::floors> = None; }
        // x86: plain load; Acquire pairs with the Release half of the
        // winning CAS below so `tokens` reads after it see the credit
        // ordering of the winner (TSO: free).
        let mut l = atomic_op!(&self.last => load() @ Acquire;
        returning v; ghost g => {
            let tracked f = self.inst.borrow().observe(v as nat, &g.0);
            fl = Some(f);
        });
        // Retry on a lost race: the winner may have claimed fewer periods
        // (an older `now`), and giving up would drop ours (found by Loom).
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            let tracked mut un: Option<bucket_sm::unspent> = None;
            let tracked mut pd: Option<bucket_sm::pending> = None;
        }
        let mut k;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant_except_break
                self.wf(),
                period as nat == self.sm().period(), period > 0,
                burst as nat == self.sm().burst(),
                fl is Some, fl->0.instance_id() == self.sm().id(), fl->0.element() == l as nat,
            ensures
                self.wf(),
                period as nat == self.sm().period(),
                burst as nat == self.sm().burst(),
                k == 0 ==> fl is Some && fl->0.instance_id() == self.sm().id()
                    && fl->0.element() + period > now,
                k != 0 ==> un is Some && un->0.instance_id() == self.sm().id()
                    && un->0.count() == k as nat
                    && pd is Some && pd->0.instance_id() == self.sm().id()
                    && pd->0.element() + period > now,
        ))]
        loop {
            let mut nl = l;
            k = mint(&mut nl, now, period);
            #[cfg(verus_keep_ghost)]
            proof! { lemma_mint_floor(l as int, now as int, period as int); }
            if k == 0 {
                break;
            }
            // x86: `lock cmpxchg` (full barrier). AcqRel: a CAS that
            // claims periods must not be reordered after the `tokens`
            // credit it enables (TSO: locked RMWs are never reordered).
            match atomic_op!(&self.last => compare_exchange(l, nl) @ AcqRel, Acquire;
            returning r; ghost g => {
                match r {
                    Ok(_) => {
                        let tracked (Tracked(u), Tracked(p)) = self.inst.borrow().claim(
                            k as nat, now as nat, &mut g.0, &mut g.1, &mut g.2);
                        un = Some(u);
                        pd = Some(p);
                    }
                    Err(v) => {
                        let tracked f = self.inst.borrow().observe(v as nat, &g.0);
                        fl = Some(f);
                    }
                }
            }) {
                Ok(_) => break,
                Err(v) => l = v,
            }
        }
        if k != 0 {
            #[cfg(verus_keep_ghost)]
            proof_decl! {
                let tracked u = un.tracked_unwrap();
                let tracked p = pd.tracked_unwrap();
                let tracked mut f;
            }
            #[cfg(verus_keep_ghost)]
            proof_with! { Tracked(u), Tracked(p) => Tracked(f) }
            self.credit_claimed(k, burst);
            #[cfg(verus_keep_ghost)]
            proof! { fl = Some(f); }
        }
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked floor = fl.tracked_unwrap(); }
        #[cfg(verus_keep_ghost)]
        proof_with! { |= Tracked(floor) }
        ()
    }

    /// Add the `k` periods this CPU claimed to `tokens`, capped at `burst`.
    /// Verus: consumes the claim (`un`, `pd`) and returns its `last` as a
    /// floor.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        with Tracked(un): Tracked<bucket_sm::unspent>, Tracked(pd): Tracked<bucket_sm::pending>
            -> floor: Tracked<bucket_sm::floors>
        requires
            self.wf(),
            burst as nat == self.sm().burst(),
            un.instance_id() == self.sm().id(), un.count() == k as nat,
            pd.instance_id() == self.sm().id(),
        ensures
            floor@.instance_id() == self.sm().id(),
            floor@.element() == pd.element(),
    ))]
    #[cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]
    fn credit_claimed(&self, k: u64, burst: u64) {
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            let ghost nl = pd.element();
            let tracked mut un = Some(un);
            let tracked mut pd = Some(pd);
            let tracked mut fl: Option<bucket_sm::floors> = None;
        }
        // x86: plain load.
        let mut cur = atomic_op!(&self.tokens => load() @ Acquire; ghost g => {});
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant_except_break
                self.wf(),
                burst as nat == self.sm().burst(),
                un is Some, un->0.instance_id() == self.sm().id(), un->0.count() == k as nat,
                pd is Some, pd->0.instance_id() == self.sm().id(), pd->0.element() == nl,
            ensures
                fl is Some, fl->0.instance_id() == self.sm().id(), fl->0.element() == nl,
        ))]
        loop {
            let mut t = if cur < burst { cur } else { burst };
            credit(&mut t, k, burst);
            // x86: `lock cmpxchg`. AcqRel so the credit is ordered after
            // the claim above for other CPUs' takes (TSO: free).
            match atomic_op!(&self.tokens => compare_exchange_weak(cur, t) @ AcqRel, Acquire;
            returning r; ghost g => {
                if r is Ok {
                    let tracked f = self.inst.borrow().credit(k as nat, nl, &mut g.0, &mut g.2,
                        un.tracked_take(), pd.tracked_take());
                    fl = Some(f);
                }
            }) {
                Ok(_) => break,
                Err(v) => cur = v,
            }
        }
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked floor = fl.tracked_unwrap(); }
        #[cfg(verus_keep_ghost)]
        proof_with! { |= Tracked(floor) }
        ()
    }

    /// Take one token: `true` iff one was present.
    #[cfg_attr(verus_keep_ghost, verus_spec(requires self.wf()))]
    #[cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]
    pub fn try_take(&self) -> bool {
        // x86: plain load.
        let mut cur = atomic_op!(&self.tokens => load() @ Acquire; ghost g => {});
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant self.wf()))]
        loop {
            let mut t = cur;
            if !take(&mut t, 1) {
                return false;
            }
            // x86: `lock cmpxchg`. AcqRel: the take is ordered before the
            // IPI send that follows it (TSO: locked RMW is a full barrier).
            match atomic_op!(&self.tokens => compare_exchange_weak(cur, t) @ AcqRel, Acquire;
            returning r; ghost g => {
                if r is Ok {
                    self.inst.borrow().take(&mut g.0, &mut g.1);
                }
            }) {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }
}
