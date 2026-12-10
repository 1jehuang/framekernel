//! Loom world: production files compiled against Loom atomics.

pub mod sync {
    pub use loom::hint::spin_loop;
    pub use loom::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    macro_rules! shim_const_fn {
        ($(#[$m:meta])* $v:vis fn $($rest:tt)*) => { $(#[$m])* $v fn $($rest)* };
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

    /// No TLB responder in the lock-only models.
    #[inline]
    pub fn contended_spin() {}

    /// No cost counters in the models.
    #[inline]
    pub fn lock_cost(_spins: u32) {}

    /// Lock-protected storage whose every guard dereference is a tracked
    /// mutable access: two guards alive at once (or an access not ordered
    /// by the lock's Acquire/Release) is reported by Loom as a data race.
    pub struct LockCell<T>(loom::cell::UnsafeCell<T>);

    impl<T> LockCell<T> {
        pub fn new(v: T) -> Self {
            Self(loom::cell::UnsafeCell::new(v))
        }
        pub fn get(&self) -> *mut T {
            self.0.with_mut(|p| p)
        }
    }
}

#[path = "../../hal/src/ipi_bucket.rs"]
pub mod ipi_bucket;

#[path = "../../hal/src/spinlock.rs"]
pub mod spinlock;

#[path = "../../hal/src/tlb_protocol.rs"]
pub mod tlb_protocol;

/// THREAD-SMP lease handshake under Loom's C11 memory model (the Shuttle
/// model in `kernel_lease` is sequentially consistent only).
#[path = "../../kernel/src/lease_handshake.rs"]
pub mod lease_handshake;
