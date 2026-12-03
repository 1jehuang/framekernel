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
use hal::mm::SpinLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiter {
    pid: i64,
    tid: u64,
    /// Physical address of the futex word (frame base + offset).
    key: u64,
    woken: bool,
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
            Some(w) => w.key = key,
            None => self.0.push(Waiter {
                pid,
                tid,
                key,
                woken: false,
            }),
        }
        Armed::Waiting
    }

    /// The wait ended another way (EAGAIN, ETIMEDOUT, EINTR): forget it.
    pub(super) fn cancel(&mut self, pid: i64, tid: u64) {
        self.0.retain(|w| !(w.pid == pid && w.tid == tid));
    }

    /// Process exit / exec: drop every entry of `pid`.
    pub(super) fn purge(&mut self, pid: i64) {
        self.0.retain(|w| w.pid != pid);
    }

    /// Wake up to `max` waiters on `key` outside process `waker`; returns
    /// how many were woken.
    pub(super) fn wake(&mut self, key: u64, max: usize, waker: i64) -> usize {
        let mut n = 0;
        for w in self.0.iter_mut() {
            if n == max {
                break;
            }
            if w.key == key && !w.woken && w.pid != waker {
                w.woken = true;
                n += 1;
            }
        }
        n
    }
}

/// `FUTEX_PRIVATE_FLAG`: the op is keyed by `(mm, address)`.
pub(super) const FUTEX_PRIVATE_FLAG: u64 = 128;

pub(super) static SHARED: SpinLock<Table> = SpinLock::new(Table::new());

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(t.wake(0x5004, 1, 99), 1);
        assert_eq!(t.arm(11, 1, 0x5004), Armed::Waiting);
        assert_eq!(t.arm(10, 1, 0x5004), Armed::Woken);
        assert_eq!(t.arm(10, 1, 0x5004), Armed::Waiting, "consumed once");
        // Already-woken waiters are not counted twice.
        assert_eq!(t.wake(0x5004, usize::MAX, 99), 2);
        assert_eq!(t.wake(0x5004, usize::MAX, 99), 0);
        assert_eq!(t.wake(0x6000, 0, 99), 0);
    }

    #[test]
    fn waker_never_counts_its_own_process_and_cancel_purge_forget() {
        let mut t = Table::new();
        t.arm(10, 1, 0x5000);
        assert_eq!(t.wake(0x5000, 1, 10), 0);
        t.cancel(10, 1);
        assert_eq!(t.wake(0x5000, 1, 99), 0, "cancelled waiter steals no wake");
        t.arm(10, 1, 0x5000);
        t.arm(10, 2, 0x5000);
        t.purge(10);
        assert_eq!(t.wake(0x5000, usize::MAX, 99), 0);
        assert!(!t.take_woken(10, 1));
    }
}
