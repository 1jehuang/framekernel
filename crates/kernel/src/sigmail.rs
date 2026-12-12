//! Cross-CPU signal mailbox: signals and futex unparks sent to a process
//! while it is current on another CPU.
//!
//! Pure bookkeeping (host-tested, and model-checked across CPUs by
//! `crates/modelcheck/src/kernel_sigmail.rs`, which path-includes this file).
//! The sender holds the scheduler lock and posts here instead of touching
//! the target's state, which lives on its own CPU. The target's CPU takes
//! its mail at its next syscall return ([`may_have_mail`] is the lock-free
//! hint) or when it parks (`tasks::off_cpu`), where normal delivery acts.
//! Per-mailbox invariant: its pending counter equals the number of pids with queued signal bits
//! plus the number of queued unparks, so a zero hint never hides mail
//! that was posted before the hint was read.
//!
//! Verus (`crates/kernel/verus/sigmail.rs`, this exact file), VerusSync
//! [`sigmail_sm`] for any number of pids, senders and takes, one
//! transition per production step in code order (`post_signal`: bump then
//! insert, `post_unpark`: push then bump, `take`: remove then decrement,
//! `clear`: empty then store 0), any lock-free hint read in between:
//! * `counted`: `PENDING` equals the queued items, off by the lock
//!   holder's one in-flight step; the `hint` property: a zero `PENDING`
//!   means nothing is queued except a `post_unpark` that has not returned.
//! * `sig_exact` (C12, no lost or duplicated signal): a pid's entry is
//!   exactly the signals sent to it since its last take, so each send is
//!   delivered by exactly one take (`lemma_no_lost_signal`).
//! * `unp_exact`: every unpark posted is queued or delivered, never both.
//!
//! Trusted: the steps run under the scheduler lock (one in flight), and
//! the BTreeMap/Vec code matches its transition (also Kani-checked:
//! `prove_take_only_own_mail`; Shuttle: `modelcheck/src/kernel_sigmail.rs`).

#[cfg(verus_keep_ghost)]
use verus_state_machines_macros::tokenized_state_machine;
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// Lock-free hint: false only if no mail was queued when it was read.
#[inline]
pub fn may_have_mail(counter: &AtomicU64) -> bool {
    // x86: plain MOV (TSO); Acquire pairs with the posts' locked RMWs.
    counter.load(Ordering::Acquire) != 0
}

/// Mail taken for one process.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Mail {
    /// Signal bitmask (`signal::sigbit`), 0 if none.
    pub sigs: u64,
    /// `(tid, uaddr)` of parked threads to make runnable.
    pub unpark: Vec<(u64, u64)>,
}

enum Hint {
    Private(AtomicU64),
    Scheduler(&'static AtomicU64),
}

impl Hint {
    fn counter(&self) -> &AtomicU64 {
        match self {
            Self::Private(counter) => counter,
            Self::Scheduler(counter) => counter,
        }
    }
}

/// Per-pid signal bits. Production: `BTreeMap`. Under Kani: a Vec-backed
/// map with the same API, because CBMC runs out of memory (64 GiB) on even
/// one std `BTreeMap` insert (probe harness, hosted job 20261211T064419-jeremy-2076312-19372). Trusted: std
/// `BTreeMap` meets this map contract (host tests run the real one).
#[cfg(not(kani))]
type SigMap = BTreeMap<i64, u64>;
#[cfg(kani)]
type SigMap = kani_map::VecMap;

#[cfg(kani)]
mod kani_map {
    use alloc::vec::Vec;

    pub struct VecMap(Vec<(i64, u64)>);
    pub struct Entry<'a>(&'a mut VecMap, i64);

    impl VecMap {
        pub const fn new() -> Self {
            Self(Vec::new())
        }
        pub fn clear(&mut self) {
            self.0.clear();
        }
        pub fn len(&self) -> usize {
            self.0.len()
        }
        pub fn entry(&mut self, k: i64) -> Entry<'_> {
            Entry(self, k)
        }
        fn find(&self, k: &i64) -> Option<usize> {
            let mut i = 0;
            while i < self.0.len() {
                if self.0[i].0 == *k {
                    return Some(i);
                }
                i += 1;
            }
            None
        }
        pub fn remove(&mut self, k: &i64) -> Option<u64> {
            let i = self.find(k)?;
            Some(self.0.remove(i).1)
        }
        pub fn pop_first(&mut self) -> Option<(i64, u64)> {
            let mut m = 0;
            let mut i = 1;
            while i < self.0.len() {
                if self.0[i].0 < self.0[m].0 {
                    m = i;
                }
                i += 1;
            }
            if self.0.is_empty() {
                None
            } else {
                Some(self.0.remove(m))
            }
        }
    }

    impl<'a> Entry<'a> {
        pub fn or_insert_with(self, f: impl FnOnce() -> u64) -> &'a mut u64 {
            let i = match self.0.find(&self.1) {
                Some(i) => i,
                None => {
                    self.0 .0.push((self.1, f()));
                    self.0 .0.len() - 1
                }
            };
            &mut self.0 .0[i].1
        }
    }
}

pub struct SigMail {
    hint: Hint,
    sig: SigMap,
    unpark: Vec<(i64, u64, u64)>,
}

impl SigMail {
    pub const fn new() -> Self {
        Self {
            hint: Hint::Private(AtomicU64::new(0)),
            sig: SigMap::new(),
            unpark: Vec::new(),
        }
    }

    /// Bind the lock-free poll hint owned exclusively by this scheduler.
    pub(crate) const fn scheduler(counter: &'static AtomicU64) -> Self {
        Self {
            hint: Hint::Scheduler(counter),
            sig: SigMap::new(),
            unpark: Vec::new(),
        }
    }

    /// Drop all mail (session teardown).
    pub fn clear(&mut self) {
        self.sig.clear();
        self.unpark.clear();
        // x86: plain MOV (TSO), under the scheduler lock.
        self.hint.counter().store(0, Ordering::Release);
    }

    /// Queue signal bit `bit` for `pid` (bits coalesce like Linux standard
    /// signals).
    pub fn post_signal(&mut self, pid: i64, bit: u64) {
        let counter = self.hint.counter();
        let e = self.sig.entry(pid).or_insert_with(|| {
            // x86: LOCK XADD (full barrier), under the scheduler lock.
            // x86: LOCK XADD (full barrier), after the push (sigmail_sm order).
            counter.fetch_add(1, Ordering::AcqRel);
            0
        });
        *e |= bit;
    }

    /// Queue a cross-process `FUTEX_WAKE` of thread `tid` parked on `uaddr`.
    pub fn post_unpark(&mut self, pid: i64, tid: u64, uaddr: u64) {
        self.unpark.push((pid, tid, uaddr));
        // x86: LOCK XADD (full barrier), after the push (sigmail_sm order).
        self.hint.counter().fetch_add(1, Ordering::AcqRel);
    }

    /// Take all of `pid`'s mail.
    pub fn take(&mut self, pid: i64) -> Mail {
        let mut m = Mail::default();
        let mut i = 0;
        while i < self.unpark.len() {
            let (p, tid, uaddr) = self.unpark[i];
            if p != pid {
                i += 1;
                continue;
            }
            // Order-preserving: pending wakes are delivered in post (FIFO)
            // order, like Linux's futex hash-bucket queue.
            self.unpark.remove(i);
            // x86: LOCK XADD (full barrier), after the removal.
            self.hint.counter().fetch_sub(1, Ordering::AcqRel);
            m.unpark.push((tid, uaddr));
        }
        if let Some(bits) = self.sig.remove(&pid) {
            // x86: LOCK XADD (full barrier), after the removal.
            self.hint.counter().fetch_sub(1, Ordering::AcqRel);
            m.sigs = bits;
        }
        m
    }

    /// Items queued (for the pending-count invariant in tests and models).
    pub fn queued(&self) -> u64 {
        (self.sig.len() + self.unpark.len()) as u64
    }
}

impl Default for SigMail {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(verus_keep_ghost)]
verus! {

/// Signal numbers sent to a pid at history positions `from..` (ghost).
pub open spec fn since(h: Seq<nat>, from: nat) -> Set<nat> {
    h.subrange(from as int, h.len() as int).to_set()
}

pub open spec fn hist(m: Map<int, Seq<nat>>, p: int) -> Seq<nat> {
    if m.dom().contains(p) { m[p] } else { Seq::empty() }
}

pub open spec fn upto(m: Map<int, nat>, p: int) -> nat {
    if m.dom().contains(p) { m[p] } else { 0 }
}

pub open spec fn pid_of(s: MailStep) -> int {
    match s { MailStep::SigBumped { pid } => pid, _ => 0 }
}

/// `sig_exact` for one pid.
pub open spec fn sig_ok(sig: Map<int, Set<nat>>, sent: Map<int, Seq<nat>>, taken: Map<int, nat>, p: int) -> bool {
    &&& upto(taken, p) <= hist(sent, p).len()
    &&& (sig.dom().contains(p) <==> upto(taken, p) < hist(sent, p).len())
    &&& (sig.dom().contains(p) ==> sig[p] == since(hist(sent, p), upto(taken, p)))
}

/// Lock-holder steps of `post_signal` / `post_unpark` / `take` / `clear`
/// between their map update and their `PENDING` update.
pub enum MailStep {
    Idle,
    /// `post_signal` bumped `PENDING` for a new pid entry, not yet inserted.
    SigBumped { pid: int },
    /// `post_unpark` pushed, `PENDING` not yet bumped.
    UnparkPushed,
    /// `take` removed one item, `PENDING` not yet decremented.
    Removed,
    /// `clear` emptied the maps, `PENDING` not yet stored 0.
    Cleared,
}

} // verus!

// VerusSync model of the mailbox under the scheduler lock plus the
// lock-free `PENDING` hint (`sigmail_sm`). Each production step is one
// transition, in code order; `step` is the one in-flight step of the lock
// holder (`Idle` when the lock is free).
#[cfg(verus_keep_ghost)]
tokenized_state_machine! { sigmail_sm {
    fields {
        /// `PENDING`.
        #[sharding(variable)]
        pub pending: nat,
        /// `SigMail::sig`: pid -> queued signal numbers (coalesced).
        #[sharding(variable)]
        pub sig: Map<int, Set<nat>>,
        /// `SigMail::unpark`: id -> pid (ids are send positions).
        #[sharding(variable)]
        pub unp: Map<nat, int>,
        /// Ghost: every signal sent to each pid this session, in order.
        #[sharding(variable)]
        pub sent: Map<int, Seq<nat>>,
        /// Ghost: per pid, how many of `sent` its takes have delivered.
        #[sharding(variable)]
        pub taken: Map<int, nat>,
        /// Ghost: every unpark posted this session (pid per id).
        #[sharding(variable)]
        pub unp_sent: Seq<int>,
        /// Ghost: unpark ids delivered by a `take`.
        #[sharding(variable)]
        pub unp_got: Set<nat>,
        #[sharding(variable)]
        pub step: MailStep,
    }

    /// `PENDING` matches the queued items, off by the lock holder's one
    /// in-flight step.
    #[invariant]
    pub fn counted(&self) -> bool {
        &&& self.sig.dom().finite()
        &&& self.unp.dom().finite()
        &&& match self.step {
            MailStep::Idle => self.pending == (self.sig.dom().len() + self.unp.dom().len()),
            MailStep::SigBumped { pid } => self.pending == (self.sig.dom().len() + self.unp.dom().len()) + 1 && !self.sig.dom().contains(pid),
            MailStep::UnparkPushed => self.pending + 1 == (self.sig.dom().len() + self.unp.dom().len()),
            MailStep::Removed => self.pending == (self.sig.dom().len() + self.unp.dom().len()) + 1,
            MailStep::Cleared => (self.sig.dom().len() + self.unp.dom().len()) == 0,
        }
    }

    /// Signals: a pid has an entry iff something was sent to it since its
    /// last take, and the entry is exactly those signals (no loss, no
    /// duplicate across takes).
    #[invariant]
    pub fn sig_exact(&self) -> bool {
        forall|p: int| #[trigger] sig_ok(self.sig, self.sent, self.taken, p)
    }

    /// Unparks: every one posted is queued or delivered, never both.
    #[invariant]
    pub fn unp_exact(&self) -> bool {
        &&& forall|i: nat| #[trigger] self.unp.dom().contains(i) ==>
                i < self.unp_sent.len() && self.unp[i] == self.unp_sent[i as int] && !self.unp_got.contains(i)
        &&& forall|i: nat| #[trigger] self.unp_got.contains(i) ==> i < self.unp_sent.len()
        &&& forall|i: nat| i < self.unp_sent.len() ==>
                (#[trigger] self.unp.dom().contains(i) || self.unp_got.contains(i))
    }

    init! {
        initialize() {
            init pending = 0;
            init sig = Map::empty();
            init unp = Map::empty();
            init sent = Map::empty();
            init taken = Map::empty();
            init unp_sent = Seq::empty();
            init unp_got = Set::empty();
            init step = MailStep::Idle;
        }
    }

    /// Lock-free `may_have_mail` load.
    property! {
        hint() {
            assert(pre.pending == 0 && !(pre.step is UnparkPushed) ==> pre.sig.dom().len() + pre.unp.dom().len() == 0);
        }
    }

    /// `post_signal(pid, s)` to a pid with an entry: OR the bit in.
    transition! {
        sig_or(pid: int, s: nat) {
            require pre.step is Idle;
            require pre.sig.dom().contains(pid);
            update sig = pre.sig.insert(pid, pre.sig[pid].insert(s));
            update sent = pre.sent.insert(pid, hist(pre.sent, pid).push(s));
        }
    }

    /// `post_signal` to a pid without entry, step 1: `fetch_add` (in
    /// `or_insert_with`).
    transition! {
        sig_bump(pid: int) {
            require pre.step is Idle;
            require !pre.sig.dom().contains(pid);
            update pending = pre.pending + 1;
            update step = MailStep::SigBumped { pid };
        }
    }

    /// MailStep 2: insert the entry and OR the bit in.
    transition! {
        sig_insert(s: nat) {
            require pre.step is SigBumped;
            let pid = pre.step->SigBumped_pid;
            update sig = pre.sig.insert(pid, Set::empty().insert(s));
            update sent = pre.sent.insert(pid, hist(pre.sent, pid).push(s));
            update step = MailStep::Idle;
        }
    }

    /// `post_unpark(pid, ..)` step 1: push.
    transition! {
        unp_push(pid: int) {
            require pre.step is Idle;
            let id = pre.unp_sent.len();
            update unp = pre.unp.insert(id, pid);
            update unp_sent = pre.unp_sent.push(pid);
            update step = MailStep::UnparkPushed;
        }
    }

    /// MailStep 2: `fetch_add`.
    transition! {
        unp_bump() {
            require pre.step is UnparkPushed;
            update pending = 1 + pre.pending;
            update step = MailStep::Idle;
        }
    }

    /// `take(pid)`: `swap_remove` of one of its unparks.
    transition! {
        take_unp(pid: int, id: nat) {
            require pre.step is Idle;
            require pre.unp.dom().contains(id) && pre.unp[id] == pid;
            update unp = pre.unp.remove(id);
            update unp_got = pre.unp_got.insert(id);
            update step = MailStep::Removed;
        }
    }

    /// `take(pid)`: remove its signal entry (delivered: everything sent
    /// since its last take).
    transition! {
        take_sig(pid: int) {
            require pre.step is Idle;
            require pre.sig.dom().contains(pid);
            update sig = pre.sig.remove(pid);
            update taken = pre.taken.insert(pid, hist(pre.sent, pid).len());
            update step = MailStep::Removed;
        }
    }

    /// `take`: `fetch_sub` after a removal.
    transition! {
        take_dec() {
            require pre.step is Removed;
            assert(pre.pending > 0);
            update pending = (pre.pending - 1) as nat;
            update step = MailStep::Idle;
        }
    }

    /// `clear` step 1: drop all mail (a new session's history starts).
    transition! {
        clear_maps() {
            require pre.step is Idle;
            update sig = Map::empty();
            update unp = Map::empty();
            update sent = Map::empty();
            update taken = Map::empty();
            update unp_sent = Seq::empty();
            update unp_got = Set::empty();
            update step = MailStep::Cleared;
        }
    }

    /// `clear` step 2: `PENDING.store(0)`.
    transition! {
        clear_store() {
            require pre.step is Cleared;
            update pending = 0;
            update step = MailStep::Idle;
        }
    }
    #[inductive(initialize)]
    fn initialize_inductive(post: Self) {}

    #[inductive(sig_or)]
    fn sig_or_inductive(pre: Self, post: Self, pid: int, s: nat) {
        assert forall|p: int| #[trigger] sig_ok(post.sig, post.sent, post.taken, p) by {
            assert(sig_ok(pre.sig, pre.sent, pre.taken, p));
            if p == pid {
                let h = hist(pre.sent, p);
                let f = upto(pre.taken, p) as int;
                assert(h.push(s).subrange(f, h.len() + 1int) =~= h.subrange(f, h.len() as int).push(s));
                let a = h.subrange(f, h.len() as int);
                assert forall|x: nat| a.push(s).contains(x) <==> a.to_set().insert(s).contains(x) by {
                    if x != s && a.push(s).contains(x) {
                        let j = choose|j: int| 0 <= j < a.push(s).len() && a.push(s)[j] == x;
                        assert(a[j] == x);
                    }
                    if a.contains(x) {
                        let j = choose|j: int| 0 <= j < a.len() && a[j] == x;
                        assert(a.push(s)[j] == x);
                    }
                    assert(a.push(s)[a.len() as int] == s);
                }
                assert(a.push(s).to_set() =~= a.to_set().insert(s));
            }
        }
    }

    #[inductive(sig_bump)]
    fn sig_bump_inductive(pre: Self, post: Self, pid: int) {
        assert forall|p: int| #[trigger] sig_ok(post.sig, post.sent, post.taken, p) by {
            assert(sig_ok(pre.sig, pre.sent, pre.taken, p));
        }
    }

    #[inductive(sig_insert)]
    fn sig_insert_inductive(pre: Self, post: Self, s: nat) {
        assert forall|p: int| #[trigger] sig_ok(post.sig, post.sent, post.taken, p) by {
            assert(sig_ok(pre.sig, pre.sent, pre.taken, p));
            if p == pid_of(pre.step) {
                let h = hist(pre.sent, p);
                let f = upto(pre.taken, p) as int;
                assert(f == h.len());
                assert(h.push(s).subrange(f, h.len() + 1int) =~= seq![s]);
                assert forall|x: nat| seq![s].contains(x) <==> x == s by {
                    assert(seq![s][0] == s);
                }
                assert(seq![s].to_set() =~= Set::empty().insert(s));
            }
        }
    }

    #[inductive(unp_push)]
    fn unp_push_inductive(pre: Self, post: Self, pid: int) {
        assert forall|p: int| #[trigger] sig_ok(post.sig, post.sent, post.taken, p) by {
            assert(sig_ok(pre.sig, pre.sent, pre.taken, p));
        }
    }

    #[inductive(unp_bump)]
    fn unp_bump_inductive(pre: Self, post: Self) {
        assert forall|p: int| #[trigger] sig_ok(post.sig, post.sent, post.taken, p) by {
            assert(sig_ok(pre.sig, pre.sent, pre.taken, p));
        }
    }

    #[inductive(take_unp)]
    fn take_unp_inductive(pre: Self, post: Self, pid: int, id: nat) {
        // Delivery must match the original recipient, not just consume a queued id.
        assert(id < pre.unp_sent.len() && pre.unp_sent[id as int] == pid);
        assert forall|p: int| #[trigger] sig_ok(post.sig, post.sent, post.taken, p) by {
            assert(sig_ok(pre.sig, pre.sent, pre.taken, p));
        }
    }

    #[inductive(take_sig)]
    fn take_sig_inductive(pre: Self, post: Self, pid: int) {
        assert forall|p: int| #[trigger] sig_ok(post.sig, post.sent, post.taken, p) by {
            assert(sig_ok(pre.sig, pre.sent, pre.taken, p));
            if p == pid {
            }
        }
    }

    #[inductive(take_dec)]
    fn take_dec_inductive(pre: Self, post: Self) {
        assert forall|p: int| #[trigger] sig_ok(post.sig, post.sent, post.taken, p) by {
            assert(sig_ok(pre.sig, pre.sent, pre.taken, p));
        }
    }

    #[inductive(clear_maps)]
    fn clear_maps_inductive(pre: Self, post: Self) {}

    #[inductive(clear_store)]
    fn clear_store_inductive(pre: Self, post: Self) {}

    /// No lost signal: once the lock is free, every signal sent to `p`
    /// since its last take is queued for it (so its next take delivers it).
    pub proof fn lemma_no_lost_signal(s: Self, p: int, i: int)
        requires s.invariant(), upto(s.taken, p) <= i < hist(s.sent, p).len(),
        ensures s.sig.dom().contains(p), s.sig[p].contains(hist(s.sent, p)[i]),
    {
        assert(sig_ok(s.sig, s.sent, s.taken, p));
        let f = upto(s.taken, p) as int;
        let h = hist(s.sent, p);
        assert(h.subrange(f, h.len() as int)[i - f] == h[i]);
        assert(since(hist(s.sent, p), upto(s.taken, p)).contains(hist(s.sent, p)[i]));
    }
}}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_roundtrip_keeps_pending_in_sync() {
        let mut m = SigMail::new();
        m.clear();
        m.post_signal(7, 1 << 1);
        m.post_signal(7, 1 << 9);
        m.post_unpark(7, 3, 0x1000);
        m.post_signal(8, 1);
        assert_eq!(m.hint.counter().load(Ordering::Acquire), m.queued());
        let got = m.take(7);
        assert_eq!(got.sigs, (1 << 1) | (1 << 9));
        assert_eq!(got.unpark, [(3, 0x1000)]);
        assert_eq!(m.take(7), Mail::default());
        assert_eq!(m.hint.counter().load(Ordering::Acquire), m.queued());
        assert_ne!(m.hint.counter().load(Ordering::Acquire), 0);
        m.take(8);
        assert_eq!(m.hint.counter().load(Ordering::Acquire), 0);
    }
}

/// Tenant isolation of the mailbox (composed in `FormLang/RustIsolation.lean`
/// as the `sigmail` fact, pinned by `scripts/verus_facts_lean.py`):
/// `take(p)` returns exactly the mail posted to `p`, and leaves every other
/// pid's mail as it was. Mutants: `scripts/kani-sigmail-mutants.sh`.
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    // Fixed routing traces, symbolic signal bits. The native tests exercise
    // the real BTreeMap. Kani checks mailbox logic against the map shim.
    #[kani::proof]
    #[kani::unwind(5)]
    fn prove_take_only_own_mail() {
        let mut m = SigMail::new();
        let q_sigs = kani::any::<u64>();
        m.post_signal(1, q_sigs);
        m.post_signal(2, 4);
        assert!(m.take(2).sigs == 4);
        let other = m.take(1);
        assert!(other.sigs == q_sigs);
        assert!(m.queued() == 0);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn prove_take_only_own_unparks() {
        let mut m = SigMail::new();
        // Taking the first entry must not reverse the two surviving peers.
        m.unpark = alloc::vec![(1, 11, 0), (2, 21, 0), (2, 22, 0)];
        m.hint.counter().store(3, Ordering::Relaxed);
        let got = m.take(1);
        assert!(got.unpark.len() == 1);
        assert!(got.unpark[0] == (11, 0));
        assert!(m.unpark.len() == 2);
        assert!(m.unpark[0] == (2, 21, 0));
        assert!(m.unpark[1] == (2, 22, 0));
        assert!(m.queued() == 2);
    }
}

#[cfg(test)]
mod isolation_tests {
    use super::*;

    /// Host mirror of `prove_take_only_own_mail`: interleaved mail for two
    /// pids; taking one never returns or drops the other's.
    #[test]
    fn take_only_own_mail() {
        let mut m = SigMail::new();
        m.post_unpark(2, 1, 0x10);
        m.post_unpark(1, 5, 0x20);
        m.post_signal(2, 1 << 3);
        m.post_unpark(2, 2, 0x30);
        m.post_signal(1, 1 << 4);
        m.post_unpark(1, 6, 0x40);
        let a = m.take(1);
        assert_eq!(a.sigs, 1 << 4);
        let mut u = a.unpark.clone();
        u.sort();
        assert_eq!(u, [(5, 0x20), (6, 0x40)]);
        let b = m.take(2);
        assert_eq!(b.sigs, 1 << 3);
        let mut u = b.unpark.clone();
        u.sort();
        assert_eq!(u, [(1, 0x10), (2, 0x30)]);
        assert_eq!(m.queued(), 0);
    }

    /// Pending futex wakes come out in FIFO post order (a `swap_remove`
    /// extraction returned [1, 3, 2] here).
    #[test]
    fn take_delivers_unparks_fifo() {
        let mut m = SigMail::new();
        for tid in 1..=4 {
            m.post_unpark(7, tid, 0x10);
            m.post_unpark(8, tid, 0x20);
        }
        let got: Vec<u64> = m.take(7).unpark.iter().map(|u| u.0).collect();
        assert_eq!(got, [1, 2, 3, 4]);
        let got: Vec<u64> = m.take(8).unpark.iter().map(|u| u.0).collect();
        assert_eq!(got, [1, 2, 3, 4]);
    }
}
