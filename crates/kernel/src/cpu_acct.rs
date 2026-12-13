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

// ---- Per-tenant billing (cgroup cpu.stat per tenant) ----
// The same per-CPU event stream, but a dispatch names the tenant (cgroup)
// that owns the dispatched task; each charge goes to that tenant only.

/// One CPU's scheduler event with the dispatched task's tenant.
pub enum TEv {
    Dispatch(u64, u64),
    Release(u64),
    Sample(u64),
}

pub open spec fn tev_time(e: TEv) -> u64 {
    match e { TEv::Dispatch(t, _) => t, TEv::Release(t) => t, TEv::Sample(t) => t }
}

pub open spec fn bump(b: spec_fn(u64) -> int, k: u64, d: int) -> spec_fn(u64) -> int {
    |j: u64| if j == k { b(j) + d } else { b(j) }
}

/// (billed per tenant, running (since, tenant), last event time, idle total).
pub open spec fn trun(start: u64, evs: Seq<TEv>) -> (spec_fn(u64) -> int, Option<(u64, u64)>, u64, int)
    decreases evs.len(),
{
    if evs.len() == 0 {
        (|j: u64| 0int, None, start, 0)
    } else {
        let (b, cur, last, idle) = trun(start, evs.drop_last());
        let e = evs.last();
        let t = tev_time(e);
        let b2 = match cur { Some((s, k)) => bump(b, k, delta_spec(s, t)), None => b };
        let idle2 = match cur { Some(_) => idle, None => idle + delta_spec(last, t) };
        let cur2 = match e {
            TEv::Dispatch(_, k) => Some((t, k)),
            TEv::Release(_) => None,
            TEv::Sample(_) => match cur { Some((_, k)) => Some((t, k)), None => None },
        };
        (b2, cur2, t, idle2)
    }
}

/// Sum of the bills of tenants `0..n`.
pub open spec fn tsum(b: spec_fn(u64) -> int, n: u64) -> int
    decreases n,
{
    if n == 0 { 0 } else { tsum(b, (n - 1) as u64) + b((n - 1) as u64) }
}

pub open spec fn tmonotone(start: u64, evs: Seq<TEv>) -> bool {
    forall|i: int| 0 <= i < evs.len() ==>
        (if i == 0 { start } else { tev_time(evs[i - 1]) }) <= tev_time(#[trigger] evs[i])
}

pub open spec fn tenants_below(evs: Seq<TEv>, n: u64) -> bool {
    forall|i: int| 0 <= i < evs.len() ==> match #[trigger] evs[i] { TEv::Dispatch(_, k) => k < n, _ => true }
}

proof fn lemma_tsum_bump(b: spec_fn(u64) -> int, k: u64, d: int, n: u64)
    requires k < n,
    ensures tsum(bump(b, k, d), n) == tsum(b, n) + d,
    decreases n,
{
    if (n - 1) as u64 != k {
        lemma_tsum_bump(b, k, d, (n - 1) as u64);
    } else {
        lemma_tsum_frame(b, k, d, (n - 1) as u64);
    }
}

proof fn lemma_tsum_zero(n: u64)
    ensures tsum(|j: u64| 0int, n) == 0,
    decreases n,
{
    if n > 0 { lemma_tsum_zero((n - 1) as u64); }
}

proof fn lemma_tsum_frame(b: spec_fn(u64) -> int, k: u64, d: int, n: u64)
    requires n <= k,
    ensures tsum(bump(b, k, d), n) == tsum(b, n),
    decreases n,
{
    if n > 0 { lemma_tsum_frame(b, k, d, (n - 1) as u64); }
}

/// Per-tenant conservation: with nondecreasing clock reads and tenant ids
/// below `n`, the tenants' bills plus idle time sum to the elapsed time, no
/// bill is negative, and the running stamp is the last event time.
pub proof fn lemma_tenant_conservation(start: u64, evs: Seq<TEv>, n: u64)
    requires tmonotone(start, evs), tenants_below(evs, n),
    ensures ({
        let (b, cur, last, idle) = trun(start, evs);
        &&& tsum(b, n) + idle == last - start
        &&& idle >= 0 && last >= start
        &&& forall|j: u64| #[trigger] b(j) >= 0
        &&& (cur matches Some((s, k)) ==> s == last && k < n)
    }),
    decreases evs.len(),
{
    if evs.len() > 0 {
        let p = evs.drop_last();
        assert(tmonotone(start, p)) by {
            assert forall|i: int| 0 <= i < p.len() implies
                (if i == 0 { start } else { tev_time(p[i - 1]) }) <= tev_time(#[trigger] p[i]) by {
                assert(p[i] == evs[i]);
                if i > 0 { assert(p[i - 1] == evs[i - 1]); }
            }
        }
        assert(tenants_below(p, n)) by {
            assert forall|i: int| 0 <= i < p.len() implies
                match #[trigger] p[i] { TEv::Dispatch(_, k) => k < n, _ => true } by {
                assert(p[i] == evs[i]);
            }
        }
        lemma_tenant_conservation(start, p, n);
        let m = evs.len() - 1;
        assert(evs[m] == evs.last());
        if m > 0 { assert(evs[m - 1] == p.last()); }
        let (b, cur, last, idle) = trun(start, p);
        assert(last == if m == 0 { start } else { tev_time(evs[m - 1]) });
        let t = tev_time(evs.last());
        assert(t >= last);
        assert(match evs[m] { TEv::Dispatch(_, k) => k < n, _ => true });
        let (b2, cur2, last2, idle2) = trun(start, evs);
        assert(last2 == t);
        if let Some((s, k)) = cur {
            lemma_tsum_bump(b, k, delta_spec(s, t), n);
            assert(b2 == bump(b, k, delta_spec(s, t)));
            assert(idle2 == idle);
        } else {
            assert(b2 == b);
            assert(idle2 == idle + delta_spec(last, t));
        }
        assert forall|j: u64| #[trigger] b2(j) >= 0 by {
            assert(b(j) >= 0);
        }
        assert(tsum(b2, n) + idle2 == last2 - start);
        assert(idle2 >= 0 && last2 >= start);
        match evs.last() {
            TEv::Dispatch(_, k) => { assert(cur2 == Some((t, k))); }
            TEv::Release(_) => { assert(cur2 is None); }
            TEv::Sample(_) => {}
        }
        assert(cur2 matches Some((s, k)) ==> s == last2 && k < n);
    } else {
        lemma_tsum_zero(n);
    }
}

/// No double count and idle never billed: one event changes at most the
/// running tenant's bill, by exactly the time since its stamp, and an event
/// on an idle CPU changes no bill at all.
pub proof fn lemma_step_bills_only_running(start: u64, evs: Seq<TEv>, e: TEv)
    ensures ({
        let (b, cur, _, _) = trun(start, evs);
        let b2 = trun(start, evs.push(e)).0;
        &&& (cur is None ==> forall|j: u64| #[trigger] b2(j) == b(j))
        &&& (cur matches Some((s, k)) ==> b2(k) == b(k) + delta_spec(s, tev_time(e))
                && forall|j: u64| j != k ==> #[trigger] b2(j) == b(j))
    }),
{
    assert(evs.push(e).drop_last() == evs);
}

// ---- Task ledger across exit, fork, thaw and freeze ----
// `runq::RunQueue::cpu_ns` keyed by task: fork and thaw (`live_snapshot`)
// spawn fresh pids and copy no counter, freeze leaves the run queue
// untouched (the frozen template is not a task), and exit goes through
// `RunQueue::retire`, whose per-CPU decision is [`retire_step`].

/// `retire_step`'s exact result: on the CPU running the exiting task, charge
/// its final interval and idle the CPU; elsewhere change nothing.
pub open spec fn retire_spec(acc: u64, since: u64, now: u64, here: bool) -> (u64, bool) {
    if here { (charge_spec(acc, since, now), true) } else { (acc, false) }
}

/// One CPU's event over task keys: `Spawn` is a fork/thaw child becoming
/// runnable (no charge to anyone, its key fresh), `Retire` an exit.
pub enum KEv {
    Dispatch(u64, u64),
    Release(u64),
    Sample(u64),
    Spawn(u64, u64),
    Retire(u64, u64),
}

pub open spec fn kev_time(e: KEv) -> u64 {
    match e {
        KEv::Dispatch(t, _) => t, KEv::Release(t) => t, KEv::Sample(t) => t,
        KEv::Spawn(t, _) => t, KEv::Retire(t, _) => t,
    }
}

/// (ledger per key, running (since, key), last event time, idle, exited keys).
/// Every event first charges the running task up to its time, except a
/// retire of the running task, which charges exactly what `retire_spec`
/// charges (from 0, so the delta is the charge) and idles the CPU as it says.
/// Events that do not touch the running task are charged as a sample would
/// be (`charge_split_invariant`: same total as charging it later).
pub open spec fn krun(start: u64, evs: Seq<KEv>)
    -> (spec_fn(u64) -> int, Option<(u64, u64)>, u64, int, Set<u64>)
    decreases evs.len(),
{
    if evs.len() == 0 {
        (|j: u64| 0int, None, start, 0, Set::empty())
    } else {
        let (b, cur, last, idle, dead) = krun(start, evs.drop_last());
        let e = evs.last();
        let t = kev_time(e);
        let idle2 = match cur { Some(_) => idle, None => idle + delta_spec(last, t) };
        match e {
            KEv::Retire(_, k) => match cur {
                Some((s, r)) => {
                    let (c, clear) = retire_spec(0, s, t, r == k);
                    let b2 = if r == k { bump(b, k, c as int) } else { bump(b, r, delta_spec(s, t)) };
                    let cur2 = if clear { None } else if r == k { Some((s, r)) } else { Some((t, r)) };
                    (b2, cur2, t, idle2, dead.insert(k))
                }
                None => (b, None, t, idle2, dead.insert(k)),
            },
            _ => {
                let b2 = match cur { None => b, Some((s, k)) => bump(b, k, delta_spec(s, t)) };
                let cur2 = match e {
                    KEv::Dispatch(_, k) => Some((t, k)),
                    KEv::Release(_) => None,
                    _ => match cur { Some((_, k)) => Some((t, k)), None => None },
                };
                (b2, cur2, t, idle2, dead)
            }
        }
    }
}

/// A valid history: nondecreasing clock, keys below `n`, and no exited key
/// is spawned or dispatched again (pids are fresh within a session).
pub open spec fn kvalid(start: u64, evs: Seq<KEv>, n: u64) -> bool
    decreases evs.len(),
{
    evs.len() == 0 || {
        let p = evs.drop_last();
        let (_, _, last, _, dead) = krun(start, p);
        &&& kvalid(start, p, n)
        &&& last <= kev_time(evs.last())
        &&& match evs.last() {
            KEv::Dispatch(_, k) => k < n && !dead.contains(k),
            KEv::Spawn(_, k) => k < n && !dead.contains(k),
            KEv::Retire(_, k) => k < n,
            _ => true,
        }
    }
}

/// Ledger conservation across exit, fork and thaw: bills + idle == elapsed
/// (an exit loses no time and bills no idle time), no bill is negative, the
/// CPU never runs an exited task, and the running stamp is the last time.
pub proof fn lemma_ledger_conservation(start: u64, evs: Seq<KEv>, n: u64)
    requires kvalid(start, evs, n),
    ensures ({
        let (b, cur, last, idle, dead) = krun(start, evs);
        &&& tsum(b, n) + idle == last - start
        &&& idle >= 0 && last >= start
        &&& forall|j: u64| #[trigger] b(j) >= 0
        &&& (cur matches Some((s, k)) ==> s == last && k < n && !dead.contains(k))
    }),
    decreases evs.len(),
{
    if evs.len() > 0 {
        let p = evs.drop_last();
        lemma_ledger_conservation(start, p, n);
        let (b, cur, last, idle, dead) = krun(start, p);
        let t = kev_time(evs.last());
        let (b2, cur2, last2, idle2, dead2) = krun(start, evs);
        match evs.last() {
            KEv::Retire(_, k) => {
                if let Some((s, r)) = cur {
                    if r == k {
                        assert(charge_spec(0, s, t) == delta_spec(s, t));
                        lemma_tsum_bump(b, k, delta_spec(s, t), n);
                    } else {
                        lemma_tsum_bump(b, r, delta_spec(s, t), n);
                    }
                }
            }
            _ => {
                if let Some((s, k)) = cur {
                    lemma_tsum_bump(b, k, delta_spec(s, t), n);
                }
            }
        }
        assert forall|j: u64| #[trigger] b2(j) >= 0 by {
            assert(b(j) >= 0);
        }
    } else {
        lemma_tsum_zero(n);
    }
}

/// No double count after exit or across fork/thaw: an exited task's bill is
/// final (reap keeps it, nothing adds to it), and a spawn changes no bill
/// (a fork or thaw child inherits nothing; the frozen interval before its
/// first dispatch is never billed, `lemma_step_bills_only_running`).
pub proof fn lemma_exited_and_spawn_frozen(start: u64, evs: Seq<KEv>, n: u64, e: KEv)
    requires kvalid(start, evs.push(e), n),
    ensures ({
        let (b, _, _, _, dead) = krun(start, evs);
        let b2 = krun(start, evs.push(e)).0;
        &&& forall|j: u64| dead.contains(j) ==> #[trigger] b2(j) == b(j)
        &&& (e is Spawn && krun(start, evs).1 is None) ==> forall|j: u64| #[trigger] b2(j) == b(j)
    }),
{
    assert(evs.push(e).drop_last() == evs);
    lemma_ledger_conservation(start, evs, n);
}


// A delayed usage sample cannot redistribute time between user and system,
// even if its independently sampled system counter is newer.
fn stale_read_preserves_split(
    last: &mut [(u64, u64)], d: usize, usage: u64, sys: u64, stale: u64, other_sys: u64,
)
    requires stale <= usage,
{
    let first = stat_step_at(last, d, usage, sys);
    let ghost after_first = last@;
    let second = stat_step_at(last, d, stale, other_sys);
    assert(second == first);
    assert(last@ =~= after_first);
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

/// Raw cycle sample before monotone reporting. An earlier clock reading
/// contributes no wall time; idle may precede the enclosing syscall charge.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r.0 == if now as int > start as int + kernel as int {
            now as int - start as int - kernel as int
        } else { 0int },
        r.1 == if kernel > idle { kernel as int - idle as int } else { 0int },
        r.0 as int + r.1 as int <= u64::MAX,
))]
pub fn raw_cycles(start: u64, now: u64, kernel: u64, idle: u64) -> (u64, u64) {
    let wall = charge_step(0, start, now);
    (charge_step(0, kernel, wall), charge_step(0, idle, kernel))
}

/// Exit of a task, decided per CPU (`runq::RunQueue::retire`): on the CPU
/// running it (`here`), charge its final interval and idle the CPU; on any
/// other CPU, nothing. Without this, an exiting task that was never sampled
/// lost its whole last run (up to its entire lifetime) from the ledger.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == retire_spec(acc, since, now, here),
))]
pub const fn retire_step(acc: u64, since: u64, now: u64, here: bool) -> (u64, bool) {
    if here {
        (charge_step(acc, since, now), true)
    } else {
        (acc, false)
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

/// One tenant's `cpu.stat` read against the per-tenant last-reported
/// table: only slot `d` is read or written, so one tenant's reads can
/// neither clamp nor reveal another's (`stats::cpu_stat_monotone`). An
/// out-of-range id fails closed: `(0, 0)`, table unchanged.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        final(last)@.len() == old(last)@.len(),
        forall|i: int| 0 <= i < final(last)@.len() && i != d as int ==> final(last)@[i] == old(last)@[i],
        d < old(last)@.len() ==> r == stat_spec(old(last)@[d as int].0, old(last)@[d as int].1, usage, sys)
            && final(last)@[d as int] == r,
        d >= old(last)@.len() ==> r == (0u64, 0u64),
))]
pub fn stat_step_at(last: &mut [(u64, u64)], d: usize, usage: u64, sys: u64) -> (u64, u64) {
    if d >= last.len() {
        return (0, 0);
    }
    let (pu, ps) = last[d];
    let r = stat_step(pu, ps, usage, sys);
    last[d] = r;
    r
}

#[cfg(kani)]
#[kani::proof]
fn charge_split_invariant() {
    let (acc, start, sample, end): (u64, u64, u64, u64) = kani::any();
    kani::assume(start <= sample && sample <= end);
    let split = charge_step(charge_step(acc, start, sample), sample, end);
    assert_eq!(split, charge_step(acc, start, end));
    // Independent wide arithmetic checks both routes even at saturation.
    let exact = u128::from(acc) + u128::from(end - start);
    assert_eq!(u128::from(split), exact.min(u128::from(u64::MAX)));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two tenants' `cpu.stat` reads interleaved: each tenant's reported
    /// series equals what it would see alone (no clamp from the other's
    /// higher numbers, no value of the other's visible).
    #[test]
    fn stat_step_at_isolates_tenants() {
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut shared = [(0u64, 0u64); 4];
        let mut alone = [(0u64, 0u64); 1];
        let (mut mine, mut noisy) = (0u64, 0u64);
        for _ in 0..5000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if x % 2 == 0 {
                // Tenant 2 runs far ahead: a shared last-value would clamp
                // tenant 1's report up to it.
                noisy += 1_000_000;
                stat_step_at(&mut shared, 2, noisy, noisy / 3);
            } else {
                mine += (x >> 20) % 1000;
                let want = stat_step_at(&mut alone, 0, mine, mine / 4);
                assert_eq!(stat_step_at(&mut shared, 1, mine, mine / 4), want);
            }
        }
        assert_eq!(stat_step_at(&mut shared, 9, 5, 5), (0, 0));
    }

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
