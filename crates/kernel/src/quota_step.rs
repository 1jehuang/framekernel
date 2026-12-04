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

} // verus!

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
