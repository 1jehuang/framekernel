//! The two arithmetic steps behind cgroup v2 `cpu.stat` billing, used in
//! place by production code:
//! - [`charge_step`]: every CPU charge of the run queue (`runq::RunQueue`
//!   `put_current` / `charge`): the running task's counter grows by the time
//!   since it was dispatched (or last charged) on that CPU.
//! - [`stat_step`]: every `cpu.stat` read (`linux_abi::render_cpu_stat`):
//!   the reported `(user, system)` pair, clamped against the previous read.
//!
//! Verus (`crates/kernel/verus/cpu_acct.rs`) proves, for all inputs and for
//! histories of ANY length:
//! - a charge never decreases the counter, adds exactly `now - since` (no
//!   wrap; saturates only at `u64::MAX`), and a clock that reads earlier
//!   than the dispatch stamp (thaw, TSC skew) charges nothing;
//! - per CPU, for any dispatch/release/sample history with nondecreasing
//!   timestamps, charged time + idle time (no task on the CPU) == elapsed
//!   time: busy time is billed exactly once and idle time never is; a task
//!   dispatched after a freeze/thaw gap is charged only from its dispatch;
//! - `cpu.stat`: user, system and usage never decrease across reads, usage
//!   == user + system, usage is at least the raw usage, and a raw sample
//!   that is already consistent with the previous read is reported exactly.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn delta_spec(since: u64, now: u64) -> int {
    if now > since { now - since } else { 0 }
}

pub open spec fn charge_spec(acc: u64, since: u64, now: u64) -> u64 {
    if acc + delta_spec(since, now) > u64::MAX { u64::MAX } else { (acc + delta_spec(since, now)) as u64 }
}

/// One CPU's scheduler event: dispatch a task, release the CPU (block,
/// exit, idle), or an accounting read that charges the running task.
pub enum Ev {
    Dispatch(u64),
    Release(u64),
    Sample(u64),
}

pub open spec fn ev_time(e: Ev) -> u64 {
    match e { Ev::Dispatch(t) => t, Ev::Release(t) => t, Ev::Sample(t) => t }
}

/// CPU state: (charged total, running since, last event time, idle total).
/// `since` is `None` while the CPU is idle. Idle is ghost bookkeeping.
pub open spec fn run(start: u64, evs: Seq<Ev>) -> (int, Option<u64>, u64, int)
    decreases evs.len(),
{
    if evs.len() == 0 {
        (0, None, start, 0)
    } else {
        let (acc, cur, last, idle) = run(start, evs.drop_last());
        let e = evs.last();
        let t = ev_time(e);
        // Production: put_current/charge charge the running task first.
        let acc2 = match cur { Some(s) => acc + delta_spec(s, t), None => acc };
        let idle2 = match cur { Some(_) => idle, None => idle + delta_spec(last, t) };
        let cur2 = match e {
            Ev::Dispatch(_) => Some(t),
            Ev::Release(_) => None,
            Ev::Sample(_) => match cur { Some(_) => Some(t), None => None },
        };
        (acc2, cur2, t, idle2)
    }
}

pub open spec fn monotone(start: u64, evs: Seq<Ev>) -> bool {
    forall|i: int| 0 <= i < evs.len() ==>
        (if i == 0 { start } else { ev_time(evs[i - 1]) }) <= ev_time(#[trigger] evs[i])
}

/// Conservation: with nondecreasing clock reads, charged + idle == elapsed,
/// and the running task's stamp is the last event time.
pub proof fn lemma_conservation(start: u64, evs: Seq<Ev>)
    requires monotone(start, evs),
    ensures ({
        let (acc, cur, last, idle) = run(start, evs);
        &&& acc + idle == last - start
        &&& acc >= 0 && idle >= 0
        &&& last >= start
        &&& (cur matches Some(s) ==> s == last)
    }),
    decreases evs.len(),
{
    if evs.len() > 0 {
        let p = evs.drop_last();
        assert(monotone(start, p)) by {
            assert forall|i: int| 0 <= i < p.len() implies
                (if i == 0 { start } else { ev_time(p[i - 1]) }) <= ev_time(#[trigger] p[i]) by {
                assert(p[i] == evs[i]);
                if i > 0 { assert(p[i - 1] == evs[i - 1]); }
            }
        }
        lemma_conservation(start, p);
        let n = evs.len() - 1;
        assert(evs[n] == evs.last());
        if n > 0 { assert(evs[n - 1] == p.last()); }
        let (_, _, last, _) = run(start, p);
        assert(last == if n == 0 { start } else { ev_time(evs[n - 1]) }) by {
            if n > 0 { lemma_last_time(start, p); }
        }
    }
}

proof fn lemma_last_time(start: u64, evs: Seq<Ev>)
    requires evs.len() > 0,
    ensures run(start, evs).2 == ev_time(evs.last()),
{
}

/// Charged time never decreases, whatever the clock does (any history).
pub proof fn lemma_charge_monotone(start: u64, evs: Seq<Ev>, k: int)
    requires 0 <= k <= evs.len(),
    ensures run(start, evs.subrange(0, k)).0 <= run(start, evs).0,
    decreases evs.len() - k,
{
    if k < evs.len() {
        lemma_charge_monotone(start, evs, k + 1);
        assert(evs.subrange(0, k + 1).drop_last() == evs.subrange(0, k));
    } else {
        assert(evs.subrange(0, k) == evs);
    }
}

/// `cpu.stat` read model: (user, system) after a raw (usage, system) sample.
pub open spec fn stat_spec(pu: u64, ps: u64, usage: u64, sys: u64) -> (u64, u64) {
    if pu + ps > u64::MAX {
        (pu, ps)
    } else {
        let total: int = if usage > pu + ps { usage as int } else { pu + ps };
        let hi: int = total - pu;
        let s: int = if sys < ps { ps as int } else if sys > hi { hi } else { sys as int };
        ((total - s) as u64, s as u64)
    }
}

/// Any sequence of raw samples: every reported counter is monotone.
pub open spec fn reads(pu: u64, ps: u64, raw: Seq<(u64, u64)>) -> (u64, u64)
    decreases raw.len(),
{
    if raw.len() == 0 {
        (pu, ps)
    } else {
        let (u, s) = reads(pu, ps, raw.drop_last());
        stat_spec(u, s, raw.last().0, raw.last().1)
    }
}

pub proof fn lemma_reads_monotone(pu: u64, ps: u64, raw: Seq<(u64, u64)>)
    requires pu + ps <= u64::MAX,
    ensures ({
        let (u, s) = reads(pu, ps, raw);
        &&& u >= pu && s >= ps
        &&& u + s <= u64::MAX
        &&& forall|i: int| 0 <= i < raw.len() ==> u + s >= (#[trigger] raw[i]).0
    }),
    decreases raw.len(),
{
    if raw.len() > 0 {
        let p = raw.drop_last();
        lemma_reads_monotone(pu, ps, p);
        assert forall|i: int| 0 <= i < raw.len() implies
            reads(pu, ps, raw).0 + reads(pu, ps, raw).1 >= (#[trigger] raw[i]).0 by {
            if i < raw.len() - 1 { assert(raw[i] == p[i]); }
        }
    }
}

} // verus!

/// Charge `now - since` to `acc` (0 if the clock reads earlier than the
/// stamp; saturating at `u64::MAX`, never wrapping).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == charge_spec(acc, since, now),
        r >= acc,
        acc as int + delta_spec(since, now) <= u64::MAX ==> r == acc + delta_spec(since, now),
))]
pub const fn charge_step(acc: u64, since: u64, now: u64) -> u64 {
    let d = if now > since { now - since } else { 0 };
    if acc > u64::MAX - d {
        u64::MAX
    } else {
        acc + d
    }
}

/// One `cpu.stat` read: given the previous reported `(user, system)` and a
/// raw `(usage, system)` sample, the new `(user, system)`. Usage is at least
/// the raw usage and the previous total; system is the raw system clamped so
/// neither counter goes backward.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == stat_spec(pu, ps, usage, sys),
        r.0 >= pu && r.1 >= ps,
        pu + ps <= u64::MAX ==> r.0 + r.1 >= usage && r.0 + r.1 >= pu + ps,
        pu + ps <= u64::MAX && usage >= pu + ps && ps <= sys && sys as int <= usage - pu
            ==> r == ((usage - sys) as u64, sys),
))]
pub const fn stat_step(pu: u64, ps: u64, usage: u64, sys: u64) -> (u64, u64) {
    if pu > u64::MAX - ps {
        return (pu, ps);
    }
    let floor = pu + ps;
    let total = if usage > floor { usage } else { floor };
    let hi = total - pu;
    let s = if sys < ps {
        ps
    } else if sys > hi {
        hi
    } else {
        sys
    };
    (total - s, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charge_is_exact_saturating_and_ignores_backward_clock() {
        assert_eq!(charge_step(10, 100, 150), 60);
        assert_eq!(charge_step(10, 150, 100), 10);
        assert_eq!(charge_step(u64::MAX - 1, 0, 5), u64::MAX);
    }

    /// Regression: the raw system share can dip (idle is booked before the
    /// enclosing syscall's kernel time) or exceed the per-task usage; user
    /// was then reported going backward.
    #[test]
    fn stat_never_goes_backward() {
        let (u, s) = stat_step(0, 0, 1000, 200);
        assert_eq!((u, s), (800, 200));
        // system dips: clamped to the previous value, user grows.
        let (u2, s2) = stat_step(u, s, 1100, 150);
        assert_eq!((u2, s2), (900, 200));
        // system jumps past usage growth: user held, system takes the rest.
        let (u3, s3) = stat_step(u2, s2, 1200, 600);
        assert_eq!((u3, s3), (900, 300));
        // usage source falls back (session ended): totals held.
        let (u4, s4) = stat_step(u3, s3, 10, 0);
        assert_eq!((u4, s4), (900, 300));
    }
}
