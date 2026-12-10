//! Keyed pipe readiness wakes.
//!
//! A pipe lives in a [`PipeCell`]: every mutable access through its guard
//! (data in or out, a writer count change) and every read-end drop
//! ([`note`]) queues the pipe's key on this CPU. The queue is drained into
//! `RunQueue::wake(WaitOn::PipeReadable(key))` once the pipe lock is gone
//! (syscall exit, `switch_out`), because `SCHED -> pipe` is an existing lock
//! order (`flush_wbuf` under `SCHED`). The drain runs after the mutation is
//! visible, so a `poll` that checked readiness before it and blocks after it
//! sees `woken_since` and re-polls: no lost wakeup.
//!
//! A poller blocked only on pipes is therefore woken by those pipes, not by
//! every task switch of every tenant.

use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, Ordering};
use hal::mm::{SpinLock, SpinLockGuard};

/// Queued pipe keys per CPU.
static PENDING: [SpinLock<Vec<usize>>; hal::percpu::MAX_CPUS] =
    [const { SpinLock::new(Vec::new()) }; hal::percpu::MAX_CPUS];

/// Per CPU: `PENDING[cpu]` is non-empty. Written under that lock, read
/// lock-free by [`pending`] so a syscall that touched no pipe takes no
/// lock at exit (K-p1: getpid <= 3 locks). Only the owning CPU notes and
/// takes its queue, so the hint is exact for its reader.
static NONEMPTY: [AtomicBool; hal::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; hal::percpu::MAX_CPUS];

/// Queue a readiness wake for pipe `key` on this CPU.
pub(super) fn note(key: usize) {
    let cpu = hal::percpu::cpu_id();
    let mut q = PENDING[cpu].lock();
    if !q.contains(&key) {
        q.push(key);
    }
    NONEMPTY[cpu].store(true, Ordering::Release);
}

/// Take this CPU's queued pipe keys (empty when nothing changed).
pub(super) fn take() -> Vec<usize> {
    let cpu = hal::percpu::cpu_id();
    let mut q = PENDING[cpu].lock();
    NONEMPTY[cpu].store(false, Ordering::Release);
    if q.is_empty() {
        Vec::new()
    } else {
        core::mem::take(&mut *q)
    }
}

/// True when this CPU has queued wakes.
pub(super) fn pending() -> bool {
    NONEMPTY[hal::percpu::cpu_id()].load(Ordering::Acquire)
}

/// A pipe buffer whose mutations queue its readiness wake.
pub(super) struct PipeCell<T>(SpinLock<T>);

impl<T> PipeCell<T> {
    pub(super) const fn new(v: T) -> Self {
        PipeCell(SpinLock::new(v))
    }

    /// The wait key of this pipe (its address; never 0, the global IO key).
    pub(super) fn key(&self) -> usize {
        self as *const Self as usize
    }

    pub(super) fn lock(&self) -> PipeGuard<'_, T> {
        PipeGuard {
            g: self.0.lock(),
            key: self.key(),
            dirty: false,
        }
    }
}

pub(super) struct PipeGuard<'a, T> {
    g: SpinLockGuard<'a, T>,
    key: usize,
    dirty: bool,
}

impl<T> Deref for PipeGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.g
    }
}

impl<T> DerefMut for PipeGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.dirty = true;
        &mut self.g
    }
}

impl<T> Drop for PipeGuard<'_, T> {
    fn drop(&mut self) {
        if self.dirty {
            note(self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_mutations_queue_the_pipe_key() {
        // Other host tests may queue keys of their own pipes on this CPU.
        let p = PipeCell::new(0u32);
        assert_eq!(*p.lock(), 0);
        assert!(!take().contains(&p.key()), "a read-only look wakes nobody");
        *p.lock() += 1;
        *p.lock() += 1;
        let q = take();
        assert_eq!(
            q.iter().filter(|k| **k == p.key()).count(),
            1,
            "one queued key per pipe"
        );
    }
}
