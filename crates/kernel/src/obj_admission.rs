//! Keep the effective limit fixed through the checked usage CAS. Merely
//! sampling it before the CAS loop can combine a pre-shrink limit with a
//! post-shrink refund, admitting a charge that fit at no instant.
use super::ledger_sync::{SpinLock, shim_const_fn};
use super::obj_ledger::Used;

pub struct Limit(SpinLock<u64>);

impl Limit {
    shim_const_fn! {
        pub fn new(max: u64) -> Self { Self(SpinLock::new(max)) }
    }

    pub fn get(&self) -> u64 {
        *self.0.lock()
    }

    pub fn set(&self, max: u64) {
        *self.0.lock() = max;
    }

    pub fn admit(&self, used: &Used, n: u64) -> bool {
        let max = self.0.lock();
        used.try_add(*max, n)
    }
}
