//! `pids.current` release amounts at every task-death site (P1.4, whole
//! path). A live process with a thread table of `len` entries holds
//! `held(len) = max(len, 1)` charges in its session's `pids` ledger: the
//! main task (charged by fork/vfork/thaw) plus one per extra `CLONE_THREAD`
//! entry (charged by `charge_thread_id`). Its zombie holds exactly 1.
//!
//! Verus (`crates/kernel/verus/pids_flow.rs`) proves, for every event
//! history of one process (any number of clones, thread exits, execs, then
//! exit/kill and reap), that the ledger never underflows, that the
//! per-process charge equals `held` while live and 1 while a zombie, and
//! that after the reap every charge has been released exactly once
//! (`lemma_history_conserves`). `scripts/verify-pids-flow.py` checks that
//! every production release site (`threads_gone`, `reap`)
//! takes its amount from this module, so the lemma covers all callers.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// Charges a live process with `len` thread-table entries holds.
pub open spec fn held_spec(len: nat) -> nat {
    if len == 0 { 1 } else { len }
}

/// One event in a process's life, as the ledger sees it.
pub enum Ev {
    /// `clone(CLONE_THREAD)`: charge 1, one more table entry.
    Clone,
    /// `exit` of a non-last thread: its entry is removed iff it was present
    /// (`removed`); another runnable thread exists, so `len >= 2` then.
    ThreadExit { removed: bool },
    /// `execve`: every other thread dies, the new image has one entry.
    Exec,
    /// Process exit or fatal kill: other threads die, the main task stays
    /// charged as a zombie.
    Exit,
    /// The zombie is reaped (or auto-reaped).
    Reap,
}

/// Abstract per-process ledger state: `Live(charged, len)`,
/// `Zombie(charged)`, `Gone(charged)`.
pub enum St {
    Live { charged: nat, len: nat },
    Zombie { charged: nat },
    Gone { charged: nat },
}

/// The process's state invariant.
pub open spec fn good(s: St) -> bool {
    match s {
        St::Live { charged, len } => len >= 1 && charged == held_spec(len),
        St::Zombie { charged } => charged == 1,
        St::Gone { charged } => charged == 0,
    }
}

/// Events the kernel can issue in state `s` (guards of the call sites).
pub open spec fn enabled(s: St, e: Ev) -> bool {
    match (s, e) {
        (St::Live { .. }, Ev::Clone) => true,
        (St::Live { len, .. }, Ev::ThreadExit { removed }) => len >= 2 || !removed,
        (St::Live { .. }, Ev::Exec) => true,
        (St::Live { .. }, Ev::Exit) => true,
        (St::Zombie { .. }, Ev::Reap) => true,
        _ => false,
    }
}

/// Step: charges and releases use the production amounts below.
pub open spec fn step(s: St, e: Ev) -> St {
    match (s, e) {
        (St::Live { charged, len }, Ev::Clone) => St::Live { charged: charged + 1, len: len + 1 },
        (St::Live { charged, len }, Ev::ThreadExit { removed }) => {
            let r = thread_exit_spec(removed);
            St::Live { charged: (charged - r) as nat, len: (len - r) as nat }
        },
        (St::Live { charged, len }, Ev::Exec) =>
            St::Live { charged: (charged - extra_spec(len)) as nat, len: 1 },
        (St::Live { charged, len }, Ev::Exit) =>
            St::Zombie { charged: (charged - extra_spec(len)) as nat },
        (St::Zombie { charged }, Ev::Reap) => St::Gone { charged: (charged - REAP_SPEC) as nat },
        _ => s,
    }
}

pub open spec fn extra_spec(len: nat) -> nat {
    if len == 0 { 0 } else { (len - 1) as nat }
}

pub open spec fn thread_exit_spec(removed: bool) -> nat {
    if removed { 1 } else { 0 }
}

pub open spec const REAP_SPEC: nat = REAP as nat;

/// Releases never exceed the charge (no `pids` underflow) and preserve `good`.
pub proof fn lemma_step(s: St, e: Ev)
    requires good(s), enabled(s, e),
    ensures
        good(step(s, e)),
        match (s, e) {
            (St::Live { charged, len }, Ev::ThreadExit { removed }) => thread_exit_spec(removed) <= charged,
            (St::Live { charged, len }, Ev::Exec) => extra_spec(len) <= charged,
            (St::Live { charged, len }, Ev::Exit) => extra_spec(len) <= charged,
            (St::Zombie { charged }, Ev::Reap) => REAP_SPEC <= charged,
            _ => true,
        },
{
}

pub open spec fn run(s: St, h: Seq<Ev>) -> St
    decreases h.len(),
{
    if h.len() == 0 { s } else { step(run(s, h.drop_last()), h.last()) }
}

pub open spec fn valid(s: St, h: Seq<Ev>) -> bool
    decreases h.len(),
{
    h.len() == 0 || (valid(s, h.drop_last()) && enabled(run(s, h.drop_last()), h.last()))
}

/// Total charges a history makes: 1 for the main task (fork/thaw), 1 per clone.
pub open spec fn charges(h: Seq<Ev>) -> nat
    decreases h.len(),
{
    if h.len() == 0 { 1 } else {
        charges(h.drop_last()) + match h.last() { Ev::Clone => 1nat, _ => 0nat }
    }
}

/// Total releases a history makes, with the production amounts.
pub open spec fn releases(s: St, h: Seq<Ev>) -> nat
    decreases h.len(),
{
    if h.len() == 0 { 0 } else {
        let p = run(s, h.drop_last());
        releases(s, h.drop_last()) + match (p, h.last()) {
            (St::Live { .. }, Ev::ThreadExit { removed }) => thread_exit_spec(removed),
            (St::Live { len, .. }, Ev::Exec) => extra_spec(len),
            (St::Live { len, .. }, Ev::Exit) => extra_spec(len),
            (St::Zombie { .. }, Ev::Reap) => REAP_SPEC,
            _ => 0nat,
        }
    }
}

pub open spec fn charged_of(s: St) -> nat {
    match s {
        St::Live { charged, .. } => charged,
        St::Zombie { charged } => charged,
        St::Gone { charged } => charged,
    }
}

/// A thaw can start with multiple charged threads. Replace the single
/// initial task counted by `charges` with the entire starting balance.
/// This also covers resuming a history at a zombie awaiting reap.
pub proof fn lemma_suffix_conserves(s: St, h: Seq<Ev>)
    requires good(s), valid(s, h),
    ensures
        good(run(s, h)),
        releases(s, h) + charged_of(run(s, h)) + 1 == charged_of(s) + charges(h),
    decreases h.len(),
{
    if h.len() > 0 {
        lemma_suffix_conserves(s, h.drop_last());
        lemma_step(run(s, h.drop_last()), h.last());
    }
}

/// Conservation over any history from a fresh process (`len` 1, charged 1):
/// the state stays `good` (never underflows) and outstanding charge equals
/// charges minus releases. Once reaped (`Gone`), releases == charges:
/// every charge was released exactly once.
pub proof fn lemma_history_conserves(h: Seq<Ev>)
    requires valid(St::Live { charged: 1, len: 1 }, h),
    ensures
        good(run(St::Live { charged: 1, len: 1 }, h)),
        releases(St::Live { charged: 1, len: 1 }, h) + charged_of(run(St::Live { charged: 1, len: 1 }, h))
            == charges(h),
        run(St::Live { charged: 1, len: 1 }, h) is Gone ==>
            releases(St::Live { charged: 1, len: 1 }, h) == charges(h),
{
    lemma_suffix_conserves(St::Live { charged: 1, len: 1 }, h);
}

} // verus!

/// Charges released when the extra threads of a process with a `len`-entry
/// thread table die (exec, exit, fatal kill); the main task stays charged.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r as nat == extra_spec(len as nat),
))]
pub fn extra(len: u64) -> u64 {
    len.saturating_sub(1)
}

/// Charges released when a non-last thread exits: 1 iff its thread-table
/// entry was removed.
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r as nat == thread_exit_spec(removed),
))]
pub fn thread_exit(removed: bool) -> u64 {
    if !removed { 0 } else { 1 }
}

/// Charges released when a zombie is reaped (or auto-reaped).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const REAP: u64 = 1;

/// Charges a live process with `len` thread-table entries holds (thaw
/// charges this per restored process).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r as nat == held_spec(len as nat),
))]
pub fn held(len: u64) -> u64 {
    if len > 0 { len } else { 1 }
}
