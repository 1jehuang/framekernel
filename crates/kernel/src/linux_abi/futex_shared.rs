//! Cross-process (non-`FUTEX_PRIVATE_FLAG`) futex wakeups.
//!
//! Linux `get_futex_key`: a futex word on a `MAP_SHARED` page is keyed by the
//! page itself, so a `FUTEX_WAKE` in one process wakes a `FUTEX_WAIT` in
//! another that maps the same page. Private ops and private (CoW) pages stay
//! keyed by `(mm, address)` and never come here.
//!
//! A single-threaded waiter blocks its whole process and re-issues the
//! syscall on every wakeup (see `tasks::block_and_retry`). It registers here
//! under the word's physical address; a waker marks up to `n` registered
//! waiters as woken, and the woken waiter's next retry returns 0.

use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiter {
    pid: i64,
    tid: u64,
    /// Physical address of the futex word (frame base + offset).
    key: u64,
    woken: bool,
    /// `Some(uaddr)`: a thread of a multi-threaded process parked in its
    /// `futex_parked` on `uaddr` (woken by moving it to its run list).
    parked: Option<u64>,
}

/// FIFO of shared waiters (Linux wakes in queue order).
#[derive(Default)]
pub(super) struct Table(Vec<Waiter>);

/// Outcome of [`Table::arm`].
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Armed {
    /// A waker already woke this waiter: return 0 to userspace.
    Woken,
    /// Registered (or still registered): keep blocking.
    Waiting,
}

impl Table {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    /// Consume a pending wakeup for `(pid, tid)` if there is one.
    pub(super) fn take_woken(&mut self, pid: i64, tid: u64) -> bool {
        match self.0.iter().position(|w| w.pid == pid && w.tid == tid) {
            Some(i) if self.0[i].woken => {
                self.0.remove(i);
                true
            }
            _ => false,
        }
    }

    /// Register `(pid, tid)` as waiting on `key` (idempotent across retries;
    /// a pending wakeup is consumed and reported instead).
    pub(super) fn arm(&mut self, pid: i64, tid: u64, key: u64) -> Armed {
        if self.take_woken(pid, tid) {
            return Armed::Woken;
        }
        match self.0.iter_mut().find(|w| w.pid == pid && w.tid == tid) {
            Some(w) => {
                w.key = key;
                w.parked = None;
            }
            None => self.0.push(Waiter {
                pid,
                tid,
                key,
                woken: false,
                parked: None,
            }),
        }
        Armed::Waiting
    }

    /// Register thread `(pid, tid)` parked in its process's `futex_parked`
    /// on `uaddr` (replacing any older entry of the same thread).
    pub(super) fn arm_parked(&mut self, pid: i64, tid: u64, key: u64, uaddr: u64) {
        self.cancel(pid, tid);
        self.0.push(Waiter {
            pid,
            tid,
            key,
            woken: false,
            parked: Some(uaddr),
        });
    }

    /// The wait ended another way (EAGAIN, ETIMEDOUT, EINTR): forget it.
    pub(super) fn cancel(&mut self, pid: i64, tid: u64) {
        self.0.retain(|w| !(w.pid == pid && w.tid == tid));
    }

    /// A caught signal ends a single-threaded wait. If a remote FUTEX_WAKE
    /// already chose (and counted) this waiter, the wait must return 0 and
    /// leave the signal to be delivered on return (Linux `futex_wait`:
    /// `unqueue_me` failing means we were woken, so no -ERESTARTSYS), else
    /// that wake is lost. True = woken; the entry is forgotten either way.
    pub(super) fn cancel_for_signal(&mut self, pid: i64, tid: u64) -> bool {
        match self.0.iter().position(|w| w.pid == pid && w.tid == tid) {
            Some(i) => self.0.remove(i).woken,
            None => false,
        }
    }

    /// The re-check after arming saw the word changed. A wake that already
    /// chose this waiter was counted by FUTEX_WAKE, so the wait must report
    /// it (return 0, Linux `futex_wait_setup`/`unqueue_me` semantics) rather
    /// than EAGAIN, or that wake is consumed by nobody. True = woken.
    pub(super) fn cancel_or_woken(&mut self, pid: i64, tid: u64) -> bool {
        match self.0.iter().position(|w| w.pid == pid && w.tid == tid) {
            // Parked waiter removed by `wake` (unpark queued): woken.
            None => true,
            Some(i) => {
                let woken = self.0[i].woken;
                self.0.remove(i);
                woken
            }
        }
    }

    /// Process exit / exec: drop every entry of `pid`.
    pub(super) fn purge(&mut self, pid: i64) {
        self.0.retain(|w| w.pid != pid);
    }

    /// Wake up to `max` waiters on `key` outside process `waker`; returns
    /// how many were woken. A parked thread is woken by `unpark(pid, tid,
    /// uaddr)`, which returns false if it is no longer parked there (it timed
    /// out, took a signal or was woken by its own process): such stale
    /// entries are dropped without counting.
    pub(super) fn wake(
        &mut self,
        key: u64,
        max: usize,
        waker: i64,
        mut unpark: impl FnMut(i64, u64, u64) -> bool,
    ) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < self.0.len() && n < max {
            let w = self.0[i];
            if w.key != key || w.woken || w.pid == waker {
                i += 1;
                continue;
            }
            match w.parked {
                None => {
                    self.0[i].woken = true;
                    n += 1;
                    i += 1;
                }
                Some(uaddr) => {
                    self.0.remove(i);
                    n += usize::from(unpark(w.pid, w.tid, uaddr));
                }
            }
        }
        n
    }
}

/// `FUTEX_PRIVATE_FLAG`: the op is keyed by `(mm, address)`.
pub(super) const FUTEX_PRIVATE_FLAG: u64 = 128;

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn prove_purge_preserves_peer_wake_state() {
    let retiring: i64 = kani::any();
    let original: [Waiter; 3] = core::array::from_fn(|_| Waiter {
        pid: kani::any(),
        tid: kani::any(),
        key: kani::any(),
        woken: kani::any(),
        parked: kani::any(),
    });
    let mut table = Table(original.to_vec());
    table.purge(retiring);
    let mut retained = 0;
    for entry in original {
        if entry.pid != retiring {
            assert_eq!(table.0.get(retained), Some(&entry));
            retained += 1;
        }
    }
    assert_eq!(table.0.len(), retained);
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn prove_shared_wake_credit_selection() {
    let key: u64 = kani::any();
    let caller: i64 = kani::any();
    let max: usize = kani::any();
    let mut expected: [Waiter; 2] = core::array::from_fn(|_| Waiter {
        pid: kani::any(),
        tid: kani::any(),
        key: kani::any(),
        woken: kani::any(),
        parked: None,
    });
    let mut table = Table(expected.to_vec());
    let eligible = |w: &Waiter| w.pid != caller && w.key == key && !w.woken;
    let first = eligible(&expected[0]) && max > 0;
    let second = eligible(&expected[1]) && max > usize::from(first);
    expected[0].woken |= first;
    expected[1].woken |= second;
    let count = table.wake(key, max, caller, |_, _, _| unreachable!());
    assert_eq!(count, usize::from(first) + usize::from(second));
    assert_eq!(table.0.as_slice(), &expected);
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn prove_parked_callback_handoff() {
    let key: u64 = kani::any();
    let address: u64 = kani::any();
    let caller: i64 = kani::any();
    kani::assume(caller != 10 && caller != 20);
    let still_parked: bool = kani::any();
    let mut table = Table(
        [
            Waiter {
                pid: 10,
                tid: 11,
                key,
                woken: false,
                parked: Some(address),
            },
            Waiter {
                pid: 20,
                tid: 21,
                key,
                woken: false,
                parked: None,
            },
        ]
        .to_vec(),
    );
    let mut callbacks = 0;
    let n = table.wake(key, 1, caller, |pid, tid, va| {
        assert_eq!((pid, tid, va), (10, 11, address));
        callbacks += 1;
        still_parked
    });
    assert_eq!((n, callbacks), (1, 1));
    assert_eq!(table.0.len(), 1);
    assert_eq!(table.take_woken(20, 21), !still_parked);
    assert!(!table.take_woken(20, 21));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn never(_: i64, _: u64, _: u64) -> bool {
        panic!("no parked waiter expected")
    }

    #[test]
    fn parked_threads_unpark_in_fifo_and_stale_entries_steal_nothing() {
        let mut t = Table::new();
        t.arm_parked(10, 11, 0x5000, 0x7000);
        t.arm_parked(10, 12, 0x5000, 0x7000);
        t.arm(20, 20, 0x5000);
        t.arm_parked(30, 31, 0x5000, 0x9000);
        // tid 11 already left futex_parked (stale): dropped, not counted.
        let mut seen = alloc::vec::Vec::new();
        let n = t.wake(0x5000, 2, 99, |p, tid, ua| {
            seen.push((p, tid, ua));
            tid != 11
        });
        assert_eq!(n, 2);
        assert_eq!(seen, [(10, 11, 0x7000), (10, 12, 0x7000)]);
        // The stale entry did not count, so the single-threaded waiter was
        // the second wake; the other process's parked thread is next.
        assert!(t.take_woken(20, 20));
        assert_eq!(
            t.wake(0x5000, 9, 99, |p, tid, ua| (p, tid, ua) == (30, 31, 0x9000)),
            1
        );
        assert_eq!(t.wake(0x5000, 9, 99, never), 0);
        // Re-parking replaces the old entry; purge drops parked threads too.
        t.arm_parked(40, 41, 0x6000, 0x1000);
        t.arm_parked(40, 41, 0x6000, 0x2000);
        assert_eq!(t.0.len(), 1);
        t.purge(40);
        assert_eq!(t.wake(0x6000, 9, 99, never), 0);
    }

    #[test]
    fn wake_marks_fifo_and_retry_consumes_once() {
        let mut t = Table::new();
        assert_eq!(t.arm(10, 1, 0x5004), Armed::Waiting);
        assert_eq!(t.arm(11, 1, 0x5004), Armed::Waiting);
        assert_eq!(t.arm(12, 1, 0x6000), Armed::Waiting);
        // Retrying an armed wait stays waiting (no duplicate entry).
        assert_eq!(t.arm(10, 1, 0x5004), Armed::Waiting);
        assert_eq!(t.0.len(), 3);
        // Wake one: the oldest waiter on the key, never another key.
        assert_eq!(t.wake(0x5004, 1, 99, never), 1);
        assert_eq!(t.arm(11, 1, 0x5004), Armed::Waiting);
        assert_eq!(t.arm(10, 1, 0x5004), Armed::Woken);
        assert_eq!(t.arm(10, 1, 0x5004), Armed::Waiting, "consumed once");
        // Already-woken waiters are not counted twice.
        assert_eq!(t.wake(0x5004, usize::MAX, 99, never), 2);
        assert_eq!(t.wake(0x5004, usize::MAX, 99, never), 0);
        assert_eq!(t.wake(0x6000, 0, 99, never), 0);
    }

    #[test]
    fn signal_after_counted_wake_reports_the_wake_not_eintr() {
        let mut t = Table::new();
        t.arm(10, 1, 0x5000);
        t.arm(11, 1, 0x5000);
        // Remote FUTEX_WAKE(1) counts waiter 10, then a signal hits it.
        assert_eq!(t.wake(0x5000, 1, 99, never), 1);
        assert!(t.cancel_for_signal(10, 1), "counted wake must return 0");
        assert!(!t.take_woken(10, 1), "consumed exactly once");
        // An un-woken waiter takes EINTR and steals no later wake.
        assert!(!t.cancel_for_signal(11, 1));
        assert!(!t.cancel_for_signal(12, 1), "never armed");
        assert_eq!(t.wake(0x5000, 9, 99, never), 0);
    }

    #[test]
    fn waker_never_counts_its_own_process_and_cancel_purge_forget() {
        let mut t = Table::new();
        t.arm(10, 1, 0x5000);
        assert_eq!(t.wake(0x5000, 1, 10, never), 0);
        t.cancel(10, 1);
        assert_eq!(
            t.wake(0x5000, 1, 99, never),
            0,
            "cancelled waiter steals no wake"
        );
        t.arm(10, 1, 0x5000);
        t.arm(10, 2, 0x5000);
        t.purge(10);
        assert_eq!(t.wake(0x5000, usize::MAX, 99, never), 0);
        assert!(!t.take_woken(10, 1));
    }
}
