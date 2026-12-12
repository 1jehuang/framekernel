//! Lock-free core of `quota::ObjLedger`: the only code that writes its
//! `used` counter. Atomics are named through `super::ledger_sync`, so the
//! same file runs in three worlds:
//! * production (`quota.rs`): `core` atomics, the ghost blocks dropped;
//! * Loom (`crates/modelcheck/src/kernel_objledger.rs`): every interleaving
//!   of concurrent limited charges, forced charges and releases at small
//!   bounds, under the C11 memory model;
//! * Verus (`crates/kernel/verus/obj_ledger.rs`, VerusSync, against
//!   `hal/src/sync_verus.rs`): the `used` atomic owns the `used` token of
//!   [`objledger_sm`] under an atomic invariant, and every operation runs
//!   its transition. For ANY number of CPUs and any interleaving:
//!   `used == held` (the charges handed out and not yet released: no lost
//!   update, a release never underflows because it must hand back a
//!   `held` token of its size), and a limited charge commits only from a
//!   value `cur` with `cur + n <= max` (each CAS commits
//!   `quota_step::charge_step(cur)`, Verus-proved, against the exact value
//!   it replaces).
//!
//! Trusted (outside this file): `quota::ObjLedger` pairs every successful
//! charge with exactly one release of the same size (`KObj` drop, fd table;
//! Kani `prove_obj_ledger_conserves`), and forced re-charges never push
//! `used` past `u64::MAX` (they re-count objects that were counted before).

use super::ledger_sync::{AtomicU64, Ordering, atomic_op, shim_const_fn};
#[cfg(verus_keep_ghost)]
use verus_state_machines_macros::tokenized_state_machine;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(not(verus_keep_ghost))]
pub struct Used {
    used: AtomicU64,
}

#[cfg(verus_keep_ghost)]
verus! {

tokenized_state_machine!{ objledger_sm {
    fields {
        /// Value of the `used` atomic.
        #[sharding(variable)] pub used: nat,
        /// Charges handed out and not yet released (one token per charge,
        /// its count the charge's size).
        #[sharding(count)] pub held: nat,
    }

    #[invariant]
    pub fn inv_conserve(&self) -> bool {
        self.used == self.held
    }

    init!{
        initialize() {
            init used = 0;
            init held = 0;
        }
    }

    /// Successful limited-charge CAS from `cur`: fits under `max`.
    transition!{
        charge_limited(n: nat, max: nat) {
            require pre.used + n <= max;
            update used = pre.used + n;
            add held += (n);
        }
    }

    /// Forced charge (`fetch_add`).
    transition!{
        charge_forced(n: nat) {
            update used = pre.used + n;
            add held += (n);
        }
    }

    /// Release (`fetch_sub`) of a charge of `n`.
    transition!{
        release(n: nat) {
            remove held -= (n);
            assert(pre.used >= n);
            update used = (pre.used - n) as nat;
        }
    }

    #[inductive(initialize)]
    fn initialize_inductive(post: Self) {}

    #[inductive(charge_limited)]
    fn charge_limited_inductive(pre: Self, post: Self, n: nat, max: nat) {}

    #[inductive(charge_forced)]
    fn charge_forced_inductive(pre: Self, post: Self, n: nat) {}

    #[inductive(release)]
    fn release_inductive(pre: Self, post: Self, n: nat) {}
}}

struct_with_invariants!{
    pub struct Used {
        used: AtomicU64<_, objledger_sm::used, _>,
        inst: Tracked<objledger_sm::Instance>,
    }

    pub closed spec fn wf(&self) -> bool {
        invariant on used with (inst) is (v: u64, g: objledger_sm::used) {
            g.instance_id() == inst@.id() && g.value() == v as nat
        }
    }
}

impl Used {
    /// The ghost state machine instance of this counter.
    pub closed spec fn sm(&self) -> objledger_sm::Instance {
        self.inst@
    }

    /// Zero, nothing held: a fresh [`objledger_sm`] instance.
    pub fn new() -> (r: Self)
        ensures r.wf(),
    {
        let tracked (Tracked(inst), Tracked(u), Tracked(_h)) = objledger_sm::Instance::initialize();
        let tracked_inst: Tracked<objledger_sm::Instance> = Tracked(inst.clone());
        Used { used: AtomicU64::new(Ghost(tracked_inst), 0, Tracked(u)), inst: tracked_inst }
    }
}

} // verus!

impl Used {
    #[cfg(not(verus_keep_ghost))]
    shim_const_fn! {
    /// Zero.
    pub fn new() -> Self {
        Self { used: AtomicU64::new(0) }
    }
    }

    /// Current count.
    #[cfg_attr(verus_keep_ghost, verus_spec(requires self.wf()))]
    pub fn load(&self) -> u64 {
        // x86: plain MOV (TSO loads are acquire); a racy snapshot.
        atomic_op!(&self.used => load() @ Relaxed; ghost g => {})
    }

    /// Limited charge: commit `charge_step(cur, n, max)` by CAS, or fail
    /// with nothing charged. Verus: on success hands out a `held` token of
    /// `n`, committed from a value `cur` with `cur + n <= max`. Failure
    /// requires an actual observation that would exceed the limit, even
    /// after a spurious weak CAS failure. Usage can change before return.
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        with -> held: Tracked<Option<objledger_sm::held>>
        requires self.wf()
        ensures
            r == held@ is Some,
            r ==> held@->0.instance_id() == self.sm().id() && held@->0.count() == n as nat,
    ))]
    #[cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]
    pub fn try_add(&self, max: u64, n: u64) -> bool {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked mut hd: Option<objledger_sm::held> = None; }
        // Snapshot the ledger token independently of the executable retry cursor.
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost mut observed: nat = 0; }
        // x86: plain MOV; Acquire pairs with the Release half of other
        // CPUs' committing RMWs (TSO: free).
        let mut cur = atomic_op!(&self.used => load() @ Acquire; ghost g => {
            observed = g.value();
        });
        let ok;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant_except_break
                self.wf(), hd is None, cur as nat == observed,
            ensures
                self.wf(),
                ok == (observed + n as nat <= max as nat),
                ok == hd is Some,
                ok ==> hd->0.instance_id() == self.sm().id() && hd->0.count() == n as nat,
        ))]
        loop {
            let next = match crate::quota_step::charge_step(cur, n, max) {
                Some(v) => v,
                None => {
                    ok = false;
                    break;
                }
            };
            // x86: `lock cmpxchg` (full barrier). Commits `next` only
            // against the exact `cur` it was computed from.
            match atomic_op!(&self.used => compare_exchange_weak(cur, next) @ AcqRel, Acquire;
            returning r; ghost g => {
                if r is Ok {
                    let tracked h = self.inst.borrow().charge_limited(n as nat, max as nat, &mut g);
                    hd = Some(h);
                } else {
                    observed = g.value();
                }
            }) {
                Ok(_) => {
                    ok = true;
                    break;
                }
                Err(now) => cur = now,
            }
        }
        #[cfg(verus_keep_ghost)]
        proof_with! { |= Tracked(hd) }
        ok
    }

    /// Forced charge (objects already charged when first made). Verus:
    /// hands out a `held` token of `n`.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        with -> held: Tracked<objledger_sm::held>
        requires self.wf()
        ensures held@.instance_id() == self.sm().id() && held@.count() == n as nat,
    ))]
    pub fn add_forced(&self, n: u64) {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked mut hd: Option<objledger_sm::held> = None; }
        // x86: `lock xadd` (full barrier).
        atomic_op!(&self.used => fetch_add(n) @ AcqRel;
        returning old; ghost g => {
            // Trusted (module doc): forced re-charges never overflow.
            assume(old as nat + n as nat <= u64::MAX as nat);
            let tracked h = self.inst.borrow().charge_forced(n as nat, &mut g);
            hd = Some(h);
        });
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked h = hd.tracked_unwrap(); }
        #[cfg(verus_keep_ghost)]
        proof_with! { |= Tracked(h) }
        ()
    }

    /// Release `n` previously charged. Verus: takes back a `held` token of
    /// `n`, so it never underflows.
    #[cfg_attr(verus_keep_ghost, verus_spec(
        with Tracked(held): Tracked<objledger_sm::held>
        requires
            self.wf(),
            held.instance_id() == self.sm().id(), held.count() == n as nat,
    ))]
    pub fn sub(&self, n: u64) {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let tracked mut hd = Some(held); }
        // x86: `lock xadd` (full barrier).
        atomic_op!(&self.used => fetch_sub(n) @ AcqRel;
        returning old; ghost g => {
            self.inst.borrow().release(n as nat, &mut g, hd.tracked_take());
        });
    }
}
