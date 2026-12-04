//! Shuttle world: production files compiled against Shuttle atomics.

pub mod sync {
    pub use shuttle::hint::spin_loop;
    pub use shuttle::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

    macro_rules! shim_const_fn {
        ($(#[$m:meta])* $v:vis fn $($rest:tt)*) => { $(#[$m])* $v const fn $($rest)* };
    }
    pub(crate) use shim_const_fn;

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
