//! Shuttle world: production files compiled against Shuttle atomics.

pub mod sync {
    pub use shuttle::hint::spin_loop;
    pub use shuttle::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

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

    std::thread_local! {
        /// Per-model-thread hook standing in for `tlb::service_pending`.
        pub static CONTENDED: std::cell::RefCell<Option<Box<dyn Fn()>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// No cost counters in the models.
    #[inline]
    pub fn lock_cost(_spins: u32) {}

    #[inline]
    pub fn contended_spin() {
        CONTENDED.with(|c| {
            if let Some(f) = c.borrow().as_ref() {
                f()
            }
        });
    }

    pub struct LockCell<T>(core::cell::UnsafeCell<T>);

    impl<T> LockCell<T> {
        pub const fn new(v: T) -> Self {
            Self(core::cell::UnsafeCell::new(v))
        }
        pub fn get(&self) -> *mut T {
            self.0.get()
        }
    }
}

#[path = "../../hal/src/spinlock.rs"]
pub mod spinlock;

#[path = "../../hal/src/tlb_protocol.rs"]
pub mod tlb_protocol;
