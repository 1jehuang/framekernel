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

use alloc::sync::Weak;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use hal::mm::{SpinLock, SpinLockGuard};

pub(super) mod decide;
pub(super) use decide::drain_plan;

/// Queued pipe keys per CPU.
static PENDING: [SpinLock<Vec<usize>>; hal::percpu::MAX_CPUS] =
    [const { SpinLock::new(Vec::new()) }; hal::percpu::MAX_CPUS];

/// Per CPU: `PENDING[cpu]` is non-empty. Written under that lock, read
/// lock-free by [`pending`] so a syscall that touched no pipe takes no
/// lock at exit (K-p1: getpid <= 3 locks). Only the owning CPU notes and
/// takes its queue, so the hint is exact for its reader.
static NONEMPTY: [AtomicBool; hal::percpu::MAX_CPUS] =
    [const { AtomicBool::new(false) }; hal::percpu::MAX_CPUS];

/// Slot `i % N` of a per-CPU table: total for any `i` (no index panic) and
/// the identity for `cpu_id() < MAX_CPUS` (`prove_cpu_slot_total_and_exact`).
#[inline]
fn cpu_slot<T, const N: usize>(a: &[T; N], i: usize) -> &T {
    &a[i % N]
}

/// Queue a readiness wake for pipe `key` on this CPU.
pub(super) fn note(key: usize) {
    let cpu = hal::percpu::cpu_id();
    decide::note_key(&mut cpu_slot(&PENDING, cpu).lock(), key);
    cpu_slot(&NONEMPTY, cpu).store(true, Ordering::Release);
}

/// Take this CPU's queued pipe keys (empty when nothing changed).
pub(super) fn take() -> Vec<usize> {
    let cpu = hal::percpu::cpu_id();
    let mut q = cpu_slot(&PENDING, cpu).lock();
    cpu_slot(&NONEMPTY, cpu).store(false, Ordering::Release);
    if q.is_empty() {
        Vec::new()
    } else {
        core::mem::take(&mut *q)
    }
}

/// True when this CPU has queued wakes.
pub(super) fn pending() -> bool {
    cpu_slot(&NONEMPTY, hal::percpu::cpu_id()).load(Ordering::Acquire)
}

/// Readiness of a pipe-like buffer, published so `poll` needs no lock
/// (K-p5: a poller must not spin on a pipe a reader is copying out of).
pub(super) trait PipeState {
    /// The word `poll` decodes; recomputed under the lock after every
    /// mutation.
    fn ready_word(&self) -> u64;
    /// Liveness token of the other end, if any (immutable after creation;
    /// its death needs no lock to observe).
    fn peer(&self) -> Option<Weak<()>> {
        None
    }
}

/// A pipe buffer whose mutations queue its readiness wake.
///
/// Ordering (no lost wakeup): a mutating guard stores the new
/// [`PipeState::ready_word`] (Release, still under the lock) before it
/// queues the key ([`note`]), and the queue is drained into a wake only
/// later. A poller that loaded the old word (Acquire) and blocks is
/// therefore woken; one that loads after the store sees the new state.
pub(super) struct PipeCell<T> {
    lock: SpinLock<T>,
    ready: AtomicU64,
    peer: Option<Weak<()>>,
}

impl<T: PipeState> PipeCell<T> {
    pub(super) fn new(v: T) -> Self {
        PipeCell {
            ready: AtomicU64::new(v.ready_word()),
            peer: v.peer(),
            lock: SpinLock::new(v),
        }
    }

    /// Published readiness word: one Acquire load, no lock.
    pub(super) fn ready(&self) -> u64 {
        self.ready.load(Ordering::Acquire)
    }

    /// The other end still exists (true without one).
    pub(super) fn peer_alive(&self) -> bool {
        self.peer.as_ref().is_none_or(|w| w.strong_count() != 0)
    }

    /// The wait key of this pipe (its address; never 0, the global IO key).
    pub(super) fn key(&self) -> usize {
        self as *const Self as usize
    }

    pub(super) fn lock(&self) -> PipeGuard<'_, T> {
        PipeGuard {
            g: self.lock.lock(),
            ready: &self.ready,
            key: self.key(),
            dirty: false,
        }
    }
}

pub(super) struct PipeGuard<'a, T: PipeState> {
    g: SpinLockGuard<'a, T>,
    ready: &'a AtomicU64,
    key: usize,
    dirty: bool,
}

impl<T: PipeState> Deref for PipeGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.g
    }
}

impl<T: PipeState> DerefMut for PipeGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.dirty = true;
        &mut self.g
    }
}

impl<T: PipeState> Drop for PipeGuard<'_, T> {
    fn drop(&mut self) {
        if self.dirty {
            // Publish before queueing the wake (see `PipeCell`).
            self.ready.store(self.g.ready_word(), Ordering::Release);
            note(self.key);
        }
    }
}

#[cfg(kani)]
mod proofs {
    /// `cpu_slot` never panics and is exact in range: for every index it
    /// returns an element of the table, and for `i < N` exactly `a[i]`.
    #[kani::proof]
    fn prove_cpu_slot_total_and_exact() {
        let a: [u8; 4] = kani::any();
        let i: usize = kani::any();
        let v = *super::cpu_slot(&a, i);
        assert!(a.contains(&v));
        if i < 4 {
            assert!(core::ptr::eq(super::cpu_slot(&a, i), &a[i]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl PipeState for u32 {
        fn ready_word(&self) -> u64 {
            u64::from(*self)
        }
    }

    #[test]
    fn readiness_is_published_before_the_wake_is_queued() {
        let p = PipeCell::new(7u32);
        assert_eq!(p.ready(), 7, "initial state published");
        let _ = take();
        *p.lock() += 1;
        // The wake drain runs after the guard; by then the word is new,
        // so a poller woken by this key re-polls and sees the write.
        assert!(take().contains(&p.key()));
        assert_eq!(p.ready(), 8, "a woken poller sees the mutation");
        let g = p.lock();
        assert_eq!(*g, 8);
        drop(g);
        assert_eq!(p.ready(), 8, "a read-only look keeps the word");
    }

    #[test]
    fn peer_death_is_visible_without_the_lock() {
        struct S(Weak<()>);
        impl PipeState for S {
            fn ready_word(&self) -> u64 {
                0
            }
            fn peer(&self) -> Option<Weak<()>> {
                Some(self.0.clone())
            }
        }
        let t = alloc::sync::Arc::new(());
        let p = PipeCell::new(S(alloc::sync::Arc::downgrade(&t)));
        assert!(p.peer_alive());
        drop(t);
        assert!(!p.peer_alive());
        assert!(PipeCell::new(0u32).peer_alive());
    }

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
