//! Safe per-process Linux thread table (`#![forbid(unsafe_code)]`).
//!
//! Tracks `CLONE_THREAD` threads (TID, user stack, TLS `IA32_FS_BASE`, and runnable/blocked
//! state) coordinated with `FutexQueue` for multi-threaded Rust (`std::thread::spawn` / `rustc`).

extern crate alloc;

use alloc::collections::BTreeMap;

use crate::futex::{FutexQueue, Tid};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    Runnable,
    BlockedOnFutex(u64),
    Exited,
}

#[derive(Clone, Copy, Debug)]
pub struct ThreadEntry {
    pub tid: Tid,
    pub user_rsp: u64,
    pub fs_base: u64,
    pub state: ThreadState,
}

#[derive(Clone)]
pub struct ThreadTable {
    next_tid: Tid,
    pub threads: BTreeMap<Tid, ThreadEntry>,
    pub futex: FutexQueue,
}

impl ThreadTable {
    pub fn new(main_tid: Tid) -> Self {
        let mut threads = BTreeMap::new();
        threads.insert(
            main_tid,
            ThreadEntry {
                tid: main_tid,
                user_rsp: 0,
                fs_base: 0,
                state: ThreadState::Runnable,
            },
        );
        Self {
            next_tid: main_tid + 1,
            threads,
            futex: FutexQueue::new(),
        }
    }

    /// Spawn a new thread (`clone(CLONE_THREAD)`), returning its allocated TID.
    pub fn spawn_thread(&mut self, user_rsp: u64, fs_base: u64) -> Tid {
        let tid = self.next_tid;
        self.next_tid += 1;
        self.threads.insert(
            tid,
            ThreadEntry {
                tid,
                user_rsp,
                fs_base,
                state: ThreadState::Runnable,
            },
        );
        tid
    }

    /// Register a thread under a caller-allocated, globally unique `tid`.
    pub fn spawn_thread_as(&mut self, tid: Tid, user_rsp: u64, fs_base: u64) -> Tid {
        self.threads.insert(
            tid,
            ThreadEntry {
                tid,
                user_rsp,
                fs_base,
                state: ThreadState::Runnable,
            },
        );
        tid
    }

    /// Block `tid` on `uaddr` if `observed == expected`.
    pub fn futex_wait(
        &mut self,
        tid: Tid,
        uaddr: u64,
        observed: u32,
        expected: u32,
    ) -> Result<(), i64> {
        self.futex.wait(uaddr, observed, expected, tid)?;
        if let Some(t) = self.threads.get_mut(&tid) {
            t.state = ThreadState::BlockedOnFutex(uaddr);
        }
        Ok(())
    }

    /// Wake up to `max_wake` threads blocked on `uaddr`, marking them `Runnable`.
    pub fn futex_wake(&mut self, uaddr: u64, max_wake: usize) -> usize {
        let woken = self.futex.wake(uaddr, max_wake);
        for tid in &woken {
            if let Some(t) = self.threads.get_mut(tid) {
                t.state = ThreadState::Runnable;
            }
        }
        woken.len()
    }

    /// Pick the next `Runnable` thread (round-robin after `current_tid`) for yield/timer preemption.
    pub fn pick_next_runnable(&self, current_tid: Tid) -> Option<Tid> {
        let mut after = self
            .threads
            .iter()
            .filter(|(tid, t)| **tid > current_tid && t.state == ThreadState::Runnable)
            .map(|(&tid, _)| tid);
        if let Some(next) = after.next() {
            return Some(next);
        }
        self.threads
            .iter()
            .find(|(_, t)| t.state == ThreadState::Runnable)
            .map(|(&tid, _)| tid)
    }

    /// Mark `tid` as `Exited` so it is no longer scheduled.
    pub fn mark_exited(&mut self, tid: Tid) {
        if let Some(t) = self.threads.get_mut(&tid) {
            t.state = ThreadState::Exited;
        }
    }

    /// Count of currently `Runnable` threads in this process.
    pub fn runnable_count(&self) -> usize {
        self.threads
            .values()
            .filter(|t| t.state == ThreadState::Runnable)
            .count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spawn_thread_and_futex_block_wake_lifecycle() {
        let mut tt = ThreadTable::new(100);
        let t2 = tt.spawn_thread(0x8000_2000_0000, 0x8000_3000_0000);
        assert_eq!(t2, 101);
        assert_eq!(tt.threads[&t2].state, ThreadState::Runnable);

        tt.futex_wait(t2, 0x4000, 0, 0).unwrap();
        assert_eq!(tt.threads[&t2].state, ThreadState::BlockedOnFutex(0x4000));

        assert_eq!(tt.futex_wake(0x4000, 1), 1);
        assert_eq!(tt.threads[&t2].state, ThreadState::Runnable);
    }
}
