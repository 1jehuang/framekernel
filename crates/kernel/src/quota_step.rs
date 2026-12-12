//! The single charge/refund step every quota counter uses (`quota::Counter`,
//! `quota::TaskLedger` through it, and each CAS attempt of
//! `quota::ObjLedger::try_add`). Verus (`crates/kernel/verus/quota_step.rs`)
//! proves, for all inputs and for operation histories of ANY length:
//! - a charge succeeds only if the result stays `<= max`, never wraps, and
//!   adds exactly `n`; a refused charge changes nothing;
//! - a refund never goes below zero and subtracts exactly `n`;
//! - after any history of charges, refunds and `max` changes (including
//!   lowering `max` below usage, cgroup semantics) usage equals the start
//!   plus accepted charges minus accepted refunds, and every accepted charge
//!   left usage `<=` the `max` in force at that moment.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Charge model: `Some(used + n)` iff it fits under `max`.
pub open spec fn charge_spec(used: u64, n: u64, max: u64) -> Option<u64> {
    if used as int + n as int <= max as int { Some((used + n) as u64) } else { None }
}

/// Refund model: `Some(used - n)` iff `n <= used`.
pub open spec fn uncharge_spec(used: u64, n: u64) -> Option<u64> {
    if n <= used { Some((used - n) as u64) } else { None }
}

/// One tenant-visible quota operation.
pub enum Op {
    Charge(u64),
    Uncharge(u64),
    SetMax(u64),
}

/// State after a history: (used, max).
pub open spec fn run(used: u64, max: u64, ops: Seq<Op>) -> (u64, u64)
    decreases ops.len(),
{
    if ops.len() == 0 {
        (used, max)
    } else {
        let (u, m) = run(used, max, ops.drop_last());
        match ops.last() {
            Op::Charge(n) => match charge_spec(u, n, m) {
                Some(v) => (v, m),
                None => (u, m),
            },
            Op::Uncharge(n) => match uncharge_spec(u, n) {
                Some(v) => (v, m),
                None => (u, m),
            },
            Op::SetMax(x) => (u, x),
        }
    }
}

/// Net effect of the accepted operations of a history.
pub open spec fn net(used: u64, max: u64, ops: Seq<Op>) -> int
    decreases ops.len(),
{
    if ops.len() == 0 {
        0
    } else {
        let p = ops.drop_last();
        let (u, m) = run(used, max, p);
        net(used, max, p) + match ops.last() {
            Op::Charge(n) => if charge_spec(u, n, m).is_some() { n as int } else { 0 },
            Op::Uncharge(n) => if uncharge_spec(u, n).is_some() { -(n as int) } else { 0 },
            Op::SetMax(_) => 0,
        }
    }
}

/// Conservation for histories of any length: usage is exactly the start
/// plus the accepted charges minus the accepted refunds, and a history whose
/// last step is an accepted charge ends within the limit then in force.
pub proof fn lemma_history(used: u64, max: u64, ops: Seq<Op>)
    ensures
        run(used, max, ops).0 as int == used as int + net(used, max, ops),
        ops.len() > 0 ==> match ops.last() {
            Op::Charge(n) => {
                let (u, m) = run(used, max, ops.drop_last());
                charge_spec(u, n, m).is_some() ==> run(used, max, ops).0 <= m
            },
            _ => true,
        },
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_history(used, max, ops.drop_last());
    }
}

/// Usage bound of a history: the limit in force, raised only to the usage
/// at the moment a `SetMax` lowered the limit below it (cgroup semantics).
pub open spec fn cap(used: u64, max: u64, ops: Seq<Op>) -> u64
    decreases ops.len(),
{
    if ops.len() == 0 {
        if used >= max { used } else { max }
    } else {
        let p = ops.drop_last();
        match ops.last() {
            Op::SetMax(x) => {
                let u = run(used, max, p).0;
                if u >= x { u } else { x }
            },
            _ => cap(used, max, p),
        }
    }
}

/// Charges, refunds and limit changes interleaved arbitrarily (every
/// production ledger serializes them: `Counter`/`TaskLedger` under the
/// session lock, `ObjLedger` admission under its limit lock, fd charges
/// through `ObjLedger`): usage never exceeds `max(limit, usage when the
/// limit was set)`; while usage is within the limit no charge or refund
/// takes it over; and while it is over (after a lowering) no charge is
/// admitted, so it only falls.
pub proof fn lemma_race_bound(used: u64, max: u64, ops: Seq<Op>)
    ensures
        run(used, max, ops).0 <= cap(used, max, ops),
        run(used, max, ops).1 <= cap(used, max, ops),
        ops.len() > 0 && !(ops.last() is SetMax) ==> ({
            let (u, m) = run(used, max, ops.drop_last());
            &&& u <= m ==> run(used, max, ops).0 <= m
            &&& u > m ==> run(used, max, ops).0 <= u
        }),
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_race_bound(used, max, ops.drop_last());
    }
}

/// A `Txn` slot's state: the counter's `used` and what this transaction has
/// charged to it. Invariant while the transaction is open: `charged <= used`.
pub open spec fn txn_inv(used: u64, charged: u64, start: u64) -> bool {
    charged <= used && used - charged == start
}

/// Any history of transaction charges (accepted or refused) on one counter,
/// then the rollback, for histories of ANY length: `used - charged` stays the
/// usage the transaction started from, so dropping the transaction restores
/// it exactly, and a committed receipt is exactly `used - start`.
pub open spec fn txn_run(used: u64, charged: u64, max: u64, ns: Seq<u64>) -> (u64, u64)
    decreases ns.len(),
{
    if ns.len() == 0 {
        (used, charged)
    } else {
        let (u, c) = txn_run(used, charged, max, ns.drop_last());
        if c <= u {
            match charge_spec(u, ns.last(), max) {
                Some(v) => (v, (c + ns.last()) as u64),
                None => (u, c),
            }
        } else {
            (u, c)
        }
    }
}

pub proof fn lemma_txn_history(start: u64, max: u64, ns: Seq<u64>)
    ensures
        txn_inv(txn_run(start, 0, max, ns).0, txn_run(start, 0, max, ns).1, start),
        start <= max ==> txn_run(start, 0, max, ns).0 <= max,
    decreases ns.len(),
{
    if ns.len() > 0 {
        lemma_txn_history(start, max, ns.drop_last());
    }
}

/// `pids` ghost model: one slot per process, `(state, extra threads)` with
/// state 0 empty, 1 live, 2 zombie. A live process is charged `1 + threads`,
/// a zombie (only its main task remains) 1, an empty slot 0.
pub open spec fn slot_w(s: (u8, u64)) -> int {
    if s.0 == 0 { 0 } else if s.0 == 2 { 1 } else { 1 + s.1 as int }
}

pub open spec fn ghost_sum(sl: Seq<(u8, u64)>) -> int
    decreases sl.len(),
{
    if sl.len() == 0 { 0 } else { ghost_sum(sl.drop_last()) + slot_w(sl.last()) }
}

pub proof fn lemma_sum_nonneg(sl: Seq<(u8, u64)>)
    ensures ghost_sum(sl) >= 0,
    decreases sl.len(),
{
    if sl.len() > 0 { lemma_sum_nonneg(sl.drop_last()); }
}

pub proof fn lemma_sum_update(sl: Seq<(u8, u64)>, i: int, v: (u8, u64))
    requires 0 <= i < sl.len(),
    ensures
        ghost_sum(sl.update(i, v)) == ghost_sum(sl) - slot_w(sl[i]) + slot_w(v),
        ghost_sum(sl) >= slot_w(sl[i]),
    decreases sl.len(),
{
    lemma_sum_nonneg(sl);
    let u = sl.update(i, v);
    if i == sl.len() - 1 {
        assert(u.drop_last() =~= sl.drop_last());
        lemma_sum_nonneg(sl.drop_last());
    } else {
        lemma_sum_update(sl.drop_last(), i, v);
        assert(u.drop_last() =~= sl.drop_last().update(i, v));
    }
}

/// What `linux_abi::tasks` does to a process slot, and the ledger call it makes.
pub enum TaskEv {
    /// fork/vfork into an empty slot: `spawn(1)`; if creation then fails, `abort_spawn(1)`.
    Fork(nat, bool),
    /// clone(CLONE_THREAD) in a live process: `spawn(1)`.
    Clone(nat),
    /// A non-last thread exits: `threads_gone(1)`.
    ThreadExit(nat),
    /// execve de_thread: `threads_gone(threads)`.
    Exec(nat),
    /// exit_group: `threads_gone(threads)`, main task becomes a zombie.
    Exit(nat),
    /// wait4: `reap()`.
    Reap(nat),
    /// pids.max write.
    SetMax(u64),
}

/// Ledger state after one event, through the exec step specs.
pub open spec fn pids_ev(used: u64, max: u64, sl: Seq<(u8, u64)>, e: TaskEv) -> (u64, u64, Seq<(u8, u64)>) {
    match e {
        TaskEv::Fork(i, keep) => if i < sl.len() && sl[i as int].0 == 0 {
            match charge_spec(used, 1, max) {
                Some(v) => if keep { (v, max, sl.update(i as int, (1u8, 0u64))) }
                           else { (uncharge_spec(v, 1).unwrap(), max, sl) },
                None => (used, max, sl),
            }
        } else { (used, max, sl) },
        TaskEv::Clone(i) => if i < sl.len() && sl[i as int].0 == 1 {
            match charge_spec(used, 1, max) {
                Some(v) => (v, max, sl.update(i as int, (1u8, (sl[i as int].1 + 1) as u64))),
                None => (used, max, sl),
            }
        } else { (used, max, sl) },
        TaskEv::ThreadExit(i) => if i < sl.len() && sl[i as int].0 == 1 && sl[i as int].1 > 0 {
            match uncharge_spec(used, 1) {
                Some(v) => (v, max, sl.update(i as int, (1u8, (sl[i as int].1 - 1) as u64))),
                None => (used, max, sl),
            }
        } else { (used, max, sl) },
        TaskEv::Exec(i) => if i < sl.len() && sl[i as int].0 == 1 {
            match uncharge_spec(used, sl[i as int].1) {
                Some(v) => (v, max, sl.update(i as int, (1u8, 0u64))),
                None => (used, max, sl),
            }
        } else { (used, max, sl) },
        TaskEv::Exit(i) => if i < sl.len() && sl[i as int].0 == 1 {
            match uncharge_spec(used, sl[i as int].1) {
                Some(v) => (v, max, sl.update(i as int, (2u8, 0u64))),
                None => (used, max, sl),
            }
        } else { (used, max, sl) },
        TaskEv::Reap(i) => if i < sl.len() && sl[i as int].0 == 2 {
            match uncharge_spec(used, 1) {
                Some(v) => (v, max, sl.update(i as int, (0u8, 0u64))),
                None => (used, max, sl),
            }
        } else { (used, max, sl) },
        TaskEv::SetMax(m) => (used, m, sl),
    }
}

pub open spec fn pids_run(used: u64, max: u64, sl: Seq<(u8, u64)>, evs: Seq<TaskEv>) -> (u64, u64, Seq<(u8, u64)>)
    decreases evs.len(),
{
    if evs.len() == 0 { (used, max, sl) } else {
        let (u, m, s) = pids_run(used, max, sl, evs.drop_last());
        pids_ev(u, m, s, evs.last())
    }
}

/// One event keeps `used == live + extra threads + zombies` (no refund is
/// ever refused, so none is silently dropped), and an accepted spawn stays
/// within the `max` in force.
pub proof fn lemma_pids_step(used: u64, max: u64, sl: Seq<(u8, u64)>, e: TaskEv)
    requires used as int == ghost_sum(sl),
    ensures
        pids_ev(used, max, sl, e).0 as int == ghost_sum(pids_ev(used, max, sl, e).2),
        pids_ev(used, max, sl, e).0 > used ==> pids_ev(used, max, sl, e).0 <= max,
        pids_ev(used, max, sl, e).2.len() == sl.len(),
{
    match e {
        TaskEv::Fork(i, keep) => if i < sl.len() && sl[i as int].0 == 0 {
            lemma_sum_update(sl, i as int, (1u8, 0u64)); },
        TaskEv::Clone(i) => if i < sl.len() && sl[i as int].0 == 1 {
            lemma_sum_update(sl, i as int, sl[i as int]);
            // used >= 1 + threads, so an accepted charge cannot wrap the thread count.
            assert(used as int >= 1 + sl[i as int].1 as int);
            lemma_sum_update(sl, i as int, (1u8, (sl[i as int].1 + 1) as u64)); },
        TaskEv::ThreadExit(i) => if i < sl.len() && sl[i as int].0 == 1 && sl[i as int].1 > 0 {
            lemma_sum_update(sl, i as int, (1u8, (sl[i as int].1 - 1) as u64)); },
        TaskEv::Exec(i) => if i < sl.len() && sl[i as int].0 == 1 {
            lemma_sum_update(sl, i as int, (1u8, 0u64)); },
        TaskEv::Exit(i) => if i < sl.len() && sl[i as int].0 == 1 {
            lemma_sum_update(sl, i as int, (2u8, 0u64)); },
        TaskEv::Reap(i) => if i < sl.len() && sl[i as int].0 == 2 {
            lemma_sum_update(sl, i as int, (0u8, 0u64)); },
        TaskEv::SetMax(_) => {},
    }
}

/// `prove_pid_ledger_matches_tasks` for ANY number of processes and ANY
/// event history: usage always equals the ghost task count, so teardown's
/// audit (`reset() == expected`) holds and leaves 0.
pub proof fn lemma_pids_history(max: u64, sl: Seq<(u8, u64)>, evs: Seq<TaskEv>)
    requires ghost_sum(sl) == 0,
    ensures
        pids_run(0, max, sl, evs).0 as int == ghost_sum(pids_run(0, max, sl, evs).2),
    decreases evs.len(),
{
    if evs.len() > 0 {
        lemma_pids_history(max, sl, evs.drop_last());
        let (u, m, s) = pids_run(0, max, sl, evs.drop_last());
        lemma_pids_step(u, m, s, evs.last());
    }
}

/// FdTable ghost model: slot occupancy; `charged` must equal the count.
pub open spec fn occ_count(occ: Seq<bool>) -> int
    decreases occ.len(),
{
    if occ.len() == 0 { 0 } else { occ_count(occ.drop_last()) + if occ.last() { 1int } else { 0int } }
}

pub proof fn lemma_occ_update(occ: Seq<bool>, i: int, v: bool)
    requires 0 <= i < occ.len(),
    ensures
        occ_count(occ.update(i, v)) == occ_count(occ) - (if occ[i] { 1int } else { 0int }) + (if v { 1int } else { 0int }),
        0 <= occ_count(occ) <= occ.len(),
    decreases occ.len(),
{
    let u = occ.update(i, v);
    if i == occ.len() - 1 {
        assert(u.drop_last() =~= occ.drop_last());
        lemma_occ_bounds(occ.drop_last());
    } else {
        lemma_occ_update(occ.drop_last(), i, v);
        assert(u.drop_last() =~= occ.drop_last().update(i, v));
    }
}

pub proof fn lemma_occ_bounds(occ: Seq<bool>)
    ensures 0 <= occ_count(occ) <= occ.len(),
    decreases occ.len(),
{
    if occ.len() > 0 { lemma_occ_bounds(occ.drop_last()); }
}

/// What reaches an FdTable's occupancy: `install`/`alloc` into slot `fd`
/// (the ledger accepts the charge iff `ok`), and `take` (close).
pub enum FdOp {
    Install(nat, bool),
    Take(nat),
}

/// (charged, ledger usage, occupancy) after one op, through the exec steps.
pub open spec fn fd_op(charged: u64, led: int, occ: Seq<bool>, op: FdOp) -> (u64, int, Seq<bool>) {
    match op {
        FdOp::Install(i, ok) => if i < occ.len() && charged < u64::MAX {
            let (c, add) = fd_occupy_spec(charged, occ[i as int]);
            if add > 0 && !ok { (charged, led, occ) } else { (c, led + add, occ.update(i as int, true)) }
        } else { (charged, led, occ) },
        FdOp::Take(i) => if i < occ.len() && occ[i as int] && charged >= 1 {
            let (c, sub) = fd_release_spec(charged);
            (c, led - sub, occ.update(i as int, false))
        } else { (charged, led, occ) },
    }
}

pub open spec fn fd_occupy_spec(charged: u64, was: bool) -> (u64, u64) {
    if was { (charged, 0) } else { ((charged + 1) as u64, 1) }
}

pub open spec fn fd_release_spec(charged: u64) -> (u64, u64) {
    ((charged - 1) as u64, 1)
}

pub open spec fn fd_run(charged: u64, led: int, occ: Seq<bool>, ops: Seq<FdOp>) -> (u64, int, Seq<bool>)
    decreases ops.len(),
{
    if ops.len() == 0 { (charged, led, occ) } else {
        let (c, l, o) = fd_run(charged, led, occ, ops.drop_last());
        fd_op(c, l, o, ops.last())
    }
}

/// `prove_fdtable_charge_matches_slots` for ANY table size and ANY op
/// history: `charged == occupied slots` and the ledger moved by exactly the
/// change in occupancy, so `Drop` (which subtracts `charged`) returns it to
/// its baseline.
pub proof fn lemma_fd_history(charged: u64, base: int, occ: Seq<bool>, ops: Seq<FdOp>)
    requires charged as int == occ_count(occ),
    ensures ({
        let (c, l, o) = fd_run(charged, base + charged, occ, ops);
        &&& c as int == occ_count(o)
        &&& l == base + c
        &&& o.len() == occ.len()
    }),
    decreases ops.len(),
{
    if ops.len() > 0 {
        lemma_fd_history(charged, base, occ, ops.drop_last());
        let (c, l, o) = fd_run(charged, base + charged, occ, ops.drop_last());
        match ops.last() {
            FdOp::Install(i, ok) => if i < o.len() { lemma_occ_update(o, i as int, true); },
            FdOp::Take(i) => if i < o.len() { lemma_occ_update(o, i as int, false); },
        }
    }
}

/// fork/exec copy: slot `i` of the child is occupied iff the parent's was
/// and it is not closed by exec (`cloexec` shorter than the table = kept).
pub open spec fn inherit_occ(occ: Seq<bool>, clo: Seq<bool>, exec: bool) -> Seq<bool> {
    Seq::new(occ.len(), |i: int| occ[i] && !fd_drop_spec(exec, i < clo.len() && clo[i]))
}

pub open spec fn fd_drop_spec(exec: bool, cloexec: bool) -> bool {
    exec && cloexec
}

/// What `try_inherit`/`from_slots_forced` charge after counting slots
/// `0..k` through `fd_count_step`.
pub open spec fn inherit_prefix(occ: Seq<bool>, clo: Seq<bool>, exec: bool, k: int) -> int {
    occ_count(inherit_occ(occ, clo, exec).subrange(0, k))
}

/// One more slot counted: the charge for the first `k + 1` slots is the
/// charge for `k` plus this slot's survival, and the full count is the
/// child's occupied-slot count, so `charged == occupied` holds for the
/// child of ANY table size (Kani `prove_try_inherit_*` bounds lifted).
pub proof fn lemma_inherit_prefix(occ: Seq<bool>, clo: Seq<bool>, exec: bool, k: int)
    requires 0 <= k < occ.len(),
    ensures
        inherit_prefix(occ, clo, exec, k + 1) == inherit_prefix(occ, clo, exec, k)
            + if inherit_occ(occ, clo, exec)[k] { 1int } else { 0int },
        inherit_prefix(occ, clo, exec, k) <= k,
        inherit_prefix(occ, clo, exec, occ.len() as int) == occ_count(inherit_occ(occ, clo, exec)),
{
    let o = inherit_occ(occ, clo, exec);
    assert(o.subrange(0, k + 1).drop_last() =~= o.subrange(0, k));
    assert(o.subrange(0, occ.len() as int) =~= o);
    lemma_occ_bounds(o.subrange(0, k));
}

/// Occupancy of a slot table.
pub open spec fn occ_of<T>(slots: Seq<Option<T>>) -> Seq<bool> {
    Seq::new(slots.len(), |i: int| slots[i] is Some)
}

} // verus!

/// One `Txn::charge` step on one counter: charge `n` against `max` and add it
/// to the transaction's tally. Refused charges change nothing. Keeps
/// `used - charged` fixed, so the rollback below restores the start exactly.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires charged <= used,
    ensures
        match charge_spec(used, n, max) {
            Some(v) => r == Some((v, (charged + n) as u64)),
            None => r.is_none(),
        },
        match r { Some((u, c)) => c <= u && u - c == used - charged, None => true },
))]
pub const fn txn_charge_step(used: u64, charged: u64, n: u64, max: u64) -> Option<(u64, u64)> {
    match charge_step(used, n, max) {
        Some(v) => Some((v, charged + n)),
        None => None,
    }
}

/// Rollback of an uncommitted `Txn` slot: usage the transaction started from.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires charged <= used,
    ensures r == used - charged,
))]
pub const fn txn_rollback_step(used: u64, charged: u64) -> u64 {
    let start = used - charged;
    start
}

/// `TaskLedger::spawn`: charge `n` tasks before creating them.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == charge_spec(used, n, max),
))]
pub const fn pids_spawn_step(used: u64, n: u64, max: u64) -> Option<u64> {
    charge_step(used, n, max)
}

/// `TaskLedger::{abort_spawn, threads_gone}`: `n` tasks are gone.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == uncharge_spec(used, n),
))]
pub const fn pids_gone_step(used: u64, n: u64) -> Option<u64> {
    uncharge_step(used, n)
}

/// `TaskLedger::reap`: one zombie's charge, released exactly once.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == uncharge_spec(used, 1),
))]
pub const fn pids_reap_step(used: u64) -> Option<u64> {
    uncharge_step(used, 1)
}

/// `FdTable::install`: storing into a slot that was `was` occupied.
/// Returns the new `charged` and how much to charge the ledger (only an
/// empty slot needs headroom). Replacement is free even at `u64::MAX`.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires was || charged < u64::MAX,
    ensures r == fd_occupy_spec(charged, was),
))]
pub const fn fd_occupy_step(charged: u64, was: bool) -> (u64, u64) {
    if was { (charged, 0) } else { (charged + 1, 1) }
}

/// `FdTable::take` of an open slot: new `charged` and the ledger refund.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires charged >= 1,
    ensures r == fd_release_spec(charged),
))]
pub const fn fd_release_step(charged: u64) -> (u64, u64) {
    (charged - 1, 1)
}

/// `inherit_fd_table`: exec closes a CLOEXEC slot.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == fd_drop_spec(exec, cloexec),
))]
pub const fn fd_drop_on_exec(exec: bool, cloexec: bool) -> bool {
    let drop = exec && cloexec;
    drop
}

/// `try_inherit`/`from_slots_forced` counting loop: one slot of the copy,
/// occupied iff `survives`. `n` counts at most the slots already seen.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires n < u64::MAX,
    ensures r == n + if survives { 1u64 } else { 0u64 },
))]
pub const fn fd_count_step(n: u64, survives: bool) -> u64 {
    if survives { n + 1 } else { n }
}

/// fork/exec copy count (`FdTable::try_inherit`/`from_slots_forced`):
/// occupied slots of the copy, CLOEXEC slots dropped on exec (`cloexec`
/// shorter than the table keeps the rest). Verified for ANY table size:
/// the result is the child's occupied-slot count and never overflows.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(n =>
    ensures n as int == occ_count(inherit_occ(occ_of(slots@), cloexec@, exec)),
))]
pub fn inherit_count<T>(slots: &[Option<T>], cloexec: &[bool], exec: bool) -> u64 {
    let mut n: u64 = 0;
    let mut i: usize = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= slots.len(),
            n as int == inherit_prefix(occ_of(slots@), cloexec@, exec, i as int),
            n as int <= i as int,
        decreases slots.len() - i,
    ))]
    while i < slots.len() {
        let clo = if i < cloexec.len() { cloexec[i] } else { false };
        let survives = slots[i].is_some() && !fd_drop_on_exec(exec, clo);
        #[cfg(verus_keep_ghost)]
        proof! {
            lemma_inherit_prefix(occ_of(slots@), cloexec@, exec, i as int);
        }
        n = fd_count_step(n, survives);
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        if slots.len() > 0 {
            lemma_inherit_prefix(occ_of(slots@), cloexec@, exec, slots.len() as int - 1);
        } else {
            assert(inherit_occ(occ_of(slots@), cloexec@, exec).subrange(0, 0) =~= inherit_occ(occ_of(slots@), cloexec@, exec));
        }
    }
    n
}

/// One charge attempt: `Some(used + n)` if it fits under `max`, else `None`
/// (also on what would be `u64` overflow).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == charge_spec(used, n, max),
))]
pub const fn charge_step(used: u64, n: u64, max: u64) -> Option<u64> {
    if n > max || used > max - n {
        None
    } else {
        Some(used + n)
    }
}

/// One refund attempt: `Some(used - n)`, or `None` if it would go negative.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == uncharge_spec(used, n),
))]
pub const fn uncharge_step(used: u64, n: u64) -> Option<u64> {
    if n > used { None } else { Some(used - n) }
}
