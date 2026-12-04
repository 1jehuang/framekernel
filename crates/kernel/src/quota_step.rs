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
