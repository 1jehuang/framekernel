//! Safe Linux `futex(2)` wait/wake queue (`#![forbid(unsafe_code)]`).
//!
//! Tracks per-address (`uaddr`) waiting threads for `FUTEX_WAIT` / `FUTEX_WAKE`,
//! matching Linux x86_64 return semantics (`-EAGAIN` on value mismatch, woken count on wake).

extern crate alloc;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

pub type Tid = u64;
pub const EAGAIN: i64 = 11;

/// Per-address-space futex wait queue.
#[derive(Clone, Default)]
pub struct FutexQueue {
    waiters: BTreeMap<u64, VecDeque<Tid>>,
}

impl FutexQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueue `tid` on `uaddr` if `observed_val == expected_val`; otherwise return `-EAGAIN`.
    pub fn wait(
        &mut self,
        uaddr: u64,
        observed_val: u32,
        expected_val: u32,
        tid: Tid,
    ) -> Result<(), i64> {
        if observed_val != expected_val {
            return Err(-EAGAIN);
        }
        self.waiters.entry(uaddr).or_default().push_back(tid);
        Ok(())
    }

    /// Wake up to `max_wake` threads waiting on `uaddr`, returning the woken TIDs.
    pub fn wake(&mut self, uaddr: u64, max_wake: usize) -> Vec<Tid> {
        let mut woken = Vec::new();
        if let Some(q) = self.waiters.get_mut(&uaddr) {
            for _ in 0..max_wake {
                if let Some(tid) = q.pop_front() {
                    woken.push(tid);
                } else {
                    break;
                }
            }
            if q.is_empty() {
                self.waiters.remove(&uaddr);
            }
        }
        woken
    }

    pub fn waiter_count(&self, uaddr: u64) -> usize {
        self.waiters.get(&uaddr).map(|q| q.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn futex_wait_mismatch_returns_eagain_and_wake_pops_fifo() {
        let mut fq = FutexQueue::new();
        assert_eq!(fq.wait(0x1000, 1, 0, 10), Err(-EAGAIN));
        assert!(fq.wait(0x1000, 0, 0, 10).is_ok());
        assert!(fq.wait(0x1000, 0, 0, 11).is_ok());
        assert_eq!(fq.waiter_count(0x1000), 2);

        assert_eq!(fq.wake(0x1000, 1), alloc::vec![10]);
        assert_eq!(fq.wake(0x1000, 4), alloc::vec![11]);
        assert_eq!(fq.waiter_count(0x1000), 0);
    }
}
