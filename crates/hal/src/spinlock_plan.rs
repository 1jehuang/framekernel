//! Lock protocol of the kernel [`SpinLock`](super::SpinLock): the word
//! values the production code compare-exchanges and stores, and a Verus
//! proof that this protocol is a mutual-exclusion lock for any number of
//! CPUs and any interleaving.
//!
//! This exact file is compiled by rustc into `hal` (and into the Loom /
//! Shuttle worlds through `spinlock.rs`) and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/hal/verus/spinlock_plan.rs`).
//!
//! Model: one lock word and an unbounded map of threads, each at `Idle`
//! (not holding), `Held`, or `Window` (inside `SpinLockGuard::unlocked`,
//! guard alive but lock released). Hardware steps are atomic on the word:
//! `lock`/`try_lock` is a compare-exchange `ACQUIRE_EXPECT -> ACQUIRE_NEW`
//! (it may also fail spuriously: `compare_exchange_weak`), drop and the
//! start of `unlocked` store `RELEASE_VALUE`, and the end of `unlocked`
//! reacquires through `lock`. Proved (`lemma_step_inv`, `lemma_trace_inv`):
//! - mutual exclusion: at most one thread is `Held` (only it may touch the
//!   data), for every reachable state;
//! - the word is locked exactly when some thread is `Held`;
//! - no lost unlock: after a release no thread holds the lock and the next
//!   compare-exchange by anyone succeeds (`lemma_release_frees`), and a
//!   failed compare-exchange changes nothing.
//!
//! Not modelled here: the Acquire/Release memory ordering that publishes
//! the data between holders (Loom `crates/modelcheck/tests/loom_spinlock.rs`
//! under C11), and IRQ masking: the HAL `SpinLock` has no IRQ-saving
//! variant (callers that need one mask interrupts themselves).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Word value while nobody holds the lock.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const RELEASE_VALUE: bool = false;
/// `lock`/`try_lock` compare-exchange: expected current value ...
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ACQUIRE_EXPECT: bool = false;
/// ... and the value it installs.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const ACQUIRE_NEW: bool = true;
/// Initial word value of `SpinLock::new`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const INIT_VALUE: bool = false;

#[cfg(verus_keep_ghost)]
verus! {

/// Hardware compare-exchange on the lock word: `(new word, succeeded)`; a
/// weak compare-exchange may fail spuriously, leaving the word unchanged.
pub open spec fn cas_spec(cur: bool, expect: bool, new: bool, spurious: bool) -> (bool, bool) {
    if cur == expect && !spurious { (new, true) } else { (cur, false) }
}

pub enum Pc {
    Idle,
    Held,
    /// Inside `SpinLockGuard::unlocked`: guard alive, lock released.
    Window,
}

pub struct St {
    pub word: bool,
    pub pc: Map<nat, Pc>,
}

pub enum Step {
    /// `lock` / `try_lock` / end of `unlocked`: one compare-exchange
    /// (`spurious`: weak CAS failed anyway).
    Cas(nat, bool),
    /// Guard drop: store `RELEASE_VALUE`.
    Drop(nat),
    /// Start of `unlocked`: store `RELEASE_VALUE`, keep the guard.
    Unlock(nat),
}

pub open spec fn inv(s: St) -> bool {
    // mutual exclusion
    &&& forall|t: nat, u: nat| s.pc.dom().contains(t) && s.pc.dom().contains(u)
            && #[trigger] s.pc[t] == Pc::Held && #[trigger] s.pc[u] == Pc::Held ==> t == u
    // the word is locked exactly when someone holds it
    &&& (s.word != RELEASE_VALUE) == (exists|t: nat| s.pc.dom().contains(t) && #[trigger] s.pc[t] == Pc::Held)
}

/// What each step may do in the production program: only the guard owner
/// drops or opens the window; a CAS comes from a thread not holding.
pub open spec fn enabled(s: St, x: Step) -> bool {
    match x {
        Step::Cas(t, _) => s.pc.dom().contains(t) && s.pc[t] != Pc::Held,
        Step::Drop(t) => s.pc.dom().contains(t) && s.pc[t] == Pc::Held,
        Step::Unlock(t) => s.pc.dom().contains(t) && s.pc[t] == Pc::Held,
    }
}

pub open spec fn next(s: St, x: Step) -> St {
    match x {
        Step::Cas(t, sp) => {
            let (w, ok) = cas_spec(s.word, ACQUIRE_EXPECT, ACQUIRE_NEW, sp);
            if ok { St { word: w, pc: s.pc.insert(t, Pc::Held) } } else { St { word: w, pc: s.pc } }
        }
        Step::Drop(t) => St { word: RELEASE_VALUE, pc: s.pc.insert(t, Pc::Idle) },
        Step::Unlock(t) => St { word: RELEASE_VALUE, pc: s.pc.insert(t, Pc::Window) },
    }
}

pub proof fn lemma_init(pc: Map<nat, Pc>)
    requires forall|t: nat| pc.dom().contains(t) ==> #[trigger] pc[t] != Pc::Held,
    ensures inv(St { word: INIT_VALUE, pc }),
{
}

pub proof fn lemma_step_inv(s: St, x: Step)
    requires inv(s), enabled(s, x),
    ensures inv(next(s, x)),
{
    let n = next(s, x);
    match x {
        Step::Cas(t, sp) => {
            let (w, ok) = cas_spec(s.word, ACQUIRE_EXPECT, ACQUIRE_NEW, sp);
            if ok {
                assert(s.word == RELEASE_VALUE);
                assert forall|u: nat| s.pc.dom().contains(u) implies #[trigger] s.pc[u] != Pc::Held by {}
                assert(n.pc[t] == Pc::Held);
            }
        }
        Step::Drop(t) => {
            assert forall|u: nat| n.pc.dom().contains(u) implies #[trigger] n.pc[u] != Pc::Held by {
                if u != t { assert(s.pc[u] == Pc::Held ==> u == t); }
            }
        }
        Step::Unlock(t) => {
            assert forall|u: nat| n.pc.dom().contains(u) implies #[trigger] n.pc[u] != Pc::Held by {
                if u != t { assert(s.pc[u] == Pc::Held ==> u == t); }
            }
        }
    }
}

pub open spec fn run(s: St, xs: Seq<Step>) -> St
    decreases xs.len(),
{
    if xs.len() == 0 { s } else { run(next(s, xs[0]), xs.drop_first()) }
}

pub open spec fn valid(s: St, xs: Seq<Step>) -> bool
    decreases xs.len(),
{
    xs.len() == 0 || (enabled(s, xs[0]) && valid(next(s, xs[0]), xs.drop_first()))
}

/// Every reachable state of any interleaving keeps mutual exclusion.
pub proof fn lemma_trace_inv(s: St, xs: Seq<Step>)
    requires inv(s), valid(s, xs),
    ensures inv(run(s, xs)),
    decreases xs.len(),
{
    if xs.len() > 0 {
        lemma_step_inv(s, xs[0]);
        lemma_trace_inv(next(s, xs[0]), xs.drop_first());
    }
}

/// No lost unlock: after the holder releases (drop or window), nobody holds
/// the lock and any thread's next non-spurious compare-exchange acquires it.
pub proof fn lemma_release_frees(s: St, t: nat, u: nat, x: Step)
    requires
        inv(s), enabled(s, x),
        x == Step::Drop(t) || x == Step::Unlock(t),
        next(s, x).pc.dom().contains(u), next(s, x).pc[u] != Pc::Held,
    ensures
        enabled(next(s, x), Step::Cas(u, false)),
        next(next(s, x), Step::Cas(u, false)).pc[u] == Pc::Held,
{
}

/// A failed compare-exchange is a no-op (spinning never corrupts the lock).
pub proof fn lemma_failed_cas_noop(s: St, t: nat, sp: bool)
    requires inv(s), enabled(s, Step::Cas(t, sp)), s.word != RELEASE_VALUE || sp,
    ensures next(s, Step::Cas(t, sp)) == s,
{
}

/// Only count peer actions or unsuccessful retries of this acquisition.
/// Actors here identify acquisition attempts, not physical CPU numbers.
pub open spec fn waiting(s: St, t: nat, xs: Seq<Step>) -> bool
    decreases xs.len(),
{
    xs.len() == 0 || (match xs[0] {
        Step::Cas(u, sp) => u != t || sp || s.word != RELEASE_VALUE,
        Step::Drop(u) => u != t,
        Step::Unlock(u) => u != t,
    } && waiting(next(s, xs[0]), t, xs.drop_first()))
}

pub proof fn lemma_wait_window(s: St, t: nat, xs: Seq<Step>)
    requires inv(s), s.pc.dom().contains(t), s.pc[t] == Pc::Window,
             valid(s, xs), waiting(s, t, xs),
    ensures run(s, xs).pc.dom().contains(t), run(s, xs).pc[t] == Pc::Window,
    decreases xs.len(),
{
    if xs.len() > 0 {
        lemma_step_inv(s, xs[0]);
        match xs[0] {
            Step::Cas(u, sp) => {
                if u == t { lemma_failed_cas_noop(s, t, sp); }
            }
            Step::Drop(_) => {},
            Step::Unlock(_) => {},
        }
        lemma_wait_window(next(s, xs[0]), t, xs.drop_first());
    }
}

/// Neither a peer release nor a spurious failure restores guard access.
/// A final CAS restores it exactly on success. No fairness assumption.
pub proof fn lemma_reacquire(s: St, t: nat, xs: Seq<Step>, sp: bool)
    requires inv(s), enabled(s, Step::Unlock(t)),
             valid(next(s, Step::Unlock(t)), xs), waiting(next(s, Step::Unlock(t)), t, xs),
    ensures ({
        let f = run(next(s, Step::Unlock(t)), xs);
        let z = next(f, Step::Cas(t, sp));
        &&& f.pc[t] == Pc::Window
        &&& !enabled(f, Step::Drop(t))
        &&& enabled(f, Step::Cas(t, sp))
        &&& (z.pc[t] == Pc::Held) == (!sp && f.word == RELEASE_VALUE)
        &&& (z.pc[t] == Pc::Window) == (sp || f.word != RELEASE_VALUE)
        &&& inv(z)
    }),
{
    let w = next(s, Step::Unlock(t));
    lemma_step_inv(s, Step::Unlock(t));
    lemma_wait_window(w, t, xs);
    lemma_trace_inv(w, xs);
    lemma_step_inv(run(w, xs), Step::Cas(t, sp));
}

}
