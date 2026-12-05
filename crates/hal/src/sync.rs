//! Concurrency shim for code shared with the host model checkers.
//!
//! Production modules that are model-checked (`spinlock`, `tlb_protocol`)
//! name their atomics through `super::sync` instead of `core::sync::atomic`.
//! In `hal` this module is a zero-cost re-export of `core`. The host-only
//! `crates/modelcheck` crate path-includes the *same* source files inside a
//! Loom or Shuttle "world" whose `sync` module re-exports that checker's
//! atomics, so the checked code is the production code, not a copy.

pub use core::hint::spin_loop;
pub use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

/// `const fn` in production; plain `fn` in a Loom world (Loom atomics have
/// no `const` constructors).
macro_rules! shim_const_fn {
    ($(#[$m:meta])* $v:vis fn $($rest:tt)*) => { $(#[$m])* $v const fn $($rest)* };
}
pub(crate) use shim_const_fn;

/// One atomic operation of a VerusSync-proved module: `atomic_op!(&a =>
/// op(args) @ Ord, ..; ghost ..)`. Production and the model worlds call
/// the real atomic with the stated orderings and drop the ghost block; the
/// Verus world (`sync_verus.rs`) runs the ghost transition instead.
macro_rules! atomic_op {
    ($a:expr => $op:ident($($arg:expr),*) @ $($ord:ident),+ ; $($ghost:tt)*) => {
        $a.$op($($arg,)* $(::core::sync::atomic::Ordering::$ord),+)
    };
}
pub(crate) use atomic_op;

/// Hook run every 256 failed spins of a contended [`crate::mm::SpinLock`]:
/// answer pending TLB shootdowns (see `SpinLock::lock`).
#[inline]
pub fn contended_spin() {
    crate::tlb::service_pending();
}

/// One acquisition after `spins` failed attempts (`hal::cost` counters).
#[inline(always)]
pub fn lock_cost(spins: u32) {
    crate::cost::add(crate::cost::Cost::LockAcquire, 1);
    if spins != 0 {
        crate::cost::add(crate::cost::Cost::LockSpin, spins as u64);
    }
}

/// Interior-mutable storage of lock-protected data. Production: a thin
/// `core::cell::UnsafeCell`. Model worlds substitute a cell that reports
/// unsynchronized concurrent accesses as data races.
pub struct LockCell<T>(core::cell::UnsafeCell<T>);

impl<T> LockCell<T> {
    #[inline]
    pub const fn new(v: T) -> Self {
        Self(core::cell::UnsafeCell::new(v))
    }
    #[inline]
    pub fn get(&self) -> *mut T {
        self.0.get()
    }
}
