//! The kernel spinlock. Shared verbatim with `crates/modelcheck` (Loom), so
//! everything it touches goes through `super::sync`.

/// Lock-word protocol, Verus-verified (root `crates/hal/verus/spinlock_plan.rs`).
#[path = "spinlock_plan.rs"]
pub mod plan;
use core::marker::PhantomData;
use plan::{ACQUIRE_EXPECT, ACQUIRE_NEW, INIT_VALUE, RELEASE_VALUE};

use super::sync::{
    AtomicBool, LockCell, Ordering, contended_spin, lock_cost, shim_const_fn, spin_loop,
};

/// Simple spinlock for early single-core / SMP-safe kernel access.
///
/// Control (compiles): `Send` data is shareable and a guard is usable in scope.
///
/// ```
/// fn sync<S: Sync>() {}
/// sync::<hal::spinlock::SpinLock<std::sync::Arc<u8>>>();
/// let l = hal::spinlock::SpinLock::new(0u8);
/// *l.lock() += 1;
/// assert_eq!(*l.lock(), 1);
/// ```
///
/// The `unsafe impl Sync` requires `T: Send`, so non-`Send` data cannot be
/// shared across CPUs:
///
/// ```compile_fail
/// fn sync<S: Sync>() {}
/// sync::<hal::spinlock::SpinLock<std::rc::Rc<u8>>>();
/// ```
///
/// A guard borrows its lock, so the data reference cannot outlive the lock:
///
/// ```compile_fail
/// let r = {
///     let l = hal::spinlock::SpinLock::new(0u8);
///     let g = l.lock();
///     g
/// };
/// ```
pub struct SpinLock<T> {
    locked: AtomicBool,
    data: LockCell<T>,
}

// SAFETY: SpinLock enforces mutual exclusion via atomic compare-exchange.
unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    shim_const_fn! {
    pub fn new(data: T) -> Self {
        Self {
            locked: AtomicBool::new(INIT_VALUE),
            data: LockCell::new(data),
        }
    }
    }

    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        let mut spins: u32 = 0;
        while self
            .locked
            .compare_exchange_weak(
                ACQUIRE_EXPECT,
                ACQUIRE_NEW,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            spin_loop();
            // A CPU spinning here (often with interrupts off) may be the very
            // CPU a shootdown initiator holding this lock is waiting on: answer
            // pending TLB requests so the initiator cannot time out on us.
            // Pinned usercopies still never answer (`service_pending`).
            spins = spins.wrapping_add(1);
            if spins % 256 == 0 {
                contended_spin();
            }
        }
        lock_cost(spins);
        SpinLockGuard {
            lock: self,
            borrow: PhantomData,
        }
    }

    /// Acquire without spinning; `None` if held.
    pub fn try_lock(&self) -> Option<SpinLockGuard<'_, T>> {
        self.locked
            .compare_exchange(
                ACQUIRE_EXPECT,
                ACQUIRE_NEW,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .ok()
            .map(|_| SpinLockGuard {
                lock: self,
                borrow: PhantomData,
            })
    }
}

/// A shared guard exposes `&T` through `Deref`. Unlike the lock itself,
/// sharing a guard therefore requires a `Sync` payload.
///
/// ```
/// use hal::spinlock::{SpinLock, SpinLockGuard};
/// fn shared<T: Sync>() {}
/// fn movable<T: Send>() {}
/// shared::<SpinLock<core::cell::Cell<u8>>>();
/// movable::<SpinLockGuard<'static, core::cell::Cell<u8>>>();
/// shared::<SpinLockGuard<'static, u8>>();
/// ```
///
/// ```compile_fail,E0277
/// fn shared<T: Sync>() {}
/// shared::<hal::spinlock::SpinLockGuard<'static, core::cell::Cell<u8>>>();
/// ```
pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
    borrow: PhantomData<&'a mut T>,
}

impl<T> core::ops::Deref for SpinLockGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: Guard holds the spinlock exclusively.
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> core::ops::DerefMut for SpinLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: Guard holds the spinlock exclusively.
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.locked.store(RELEASE_VALUE, Ordering::Release);
    }
}

impl<T> SpinLockGuard<'_, T> {
    /// Release the lock while `f` runs (an idle wait other CPUs must be
    /// able to interrupt with work), then reacquire it. The guarded data may
    /// have changed when this returns.
    pub fn unlocked<R>(&mut self, f: impl FnOnce() -> R) -> R {
        // Restore ownership before the borrowed guard can be used or dropped,
        // including when a hosted caller unwinds out of its idle callback.
        struct Reacquire<'a, T>(&'a SpinLock<T>);
        impl<T> Drop for Reacquire<'_, T> {
            fn drop(&mut self) {
                // Transfer the acquired lock back to the existing guard.
                core::mem::forget(self.0.lock());
            }
        }
        let _reacquire = Reacquire(self.lock);
        self.lock.locked.store(RELEASE_VALUE, Ordering::Release);
        f()
    }
}
