//! Physical retention budgets for private VFS allocations, separate from
//! namespace logical delta and public CAS. The VFS currently charges private symlink target bytes.

use crate::quota::{Counter, QuotaErr};
use alloc::sync::Arc;
use hal::mm::SpinLock;

/// Provision once per tenant. Only live reservations can refund usage.
pub struct RetentionLedger {
    // Resident bytes, private disk backing bytes. Updated as one transaction.
    counters: SpinLock<(Counter, Counter)>,
}

impl core::fmt::Debug for RetentionLedger {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RetentionLedger").finish_non_exhaustive()
    }
}

impl RetentionLedger {
    pub fn new(resident_limit: u64, backing_limit: u64) -> Self {
        Self {
            counters: SpinLock::new((Counter::new(resident_limit), Counter::new(backing_limit))),
        }
    }

    /// Reserve before creating the allocation. Embed the returned token as
    /// its last field, after all charged storage. Share the containing object,
    /// not a separate reservation for every snapshot or retire-queue edge.
    pub fn reserve(self: &Arc<Self>, resident: u64, backing: u64) -> Result<Retention, QuotaErr> {
        let mut guard = self.counters.lock();
        let (mut mem, mut disk) = *guard;
        mem.try_charge(resident)?;
        disk.try_charge(backing)?;
        *guard = (mem, disk);
        Ok(Retention {
            origin: self.clone(),
            resident,
            backing,
        })
    }

    /// (Resident bytes, private disk backing bytes), from one instant.
    pub fn used(&self) -> (u64, u64) {
        let guard = self.counters.lock();
        (guard.0.used(), guard.1.used())
    }
}

/// An allocation's non-clonable reservation keeps its origin alive even
/// after the tenant exits. Failed construction refunds by ordinary drop.
#[must_use = "embed the reservation in the charged allocation"]
pub struct Retention {
    origin: Arc<RetentionLedger>,
    resident: u64,
    backing: u64,
}

impl Drop for Retention {
    fn drop(&mut self) {
        let mut guard = self.origin.counters.lock();
        let mem = guard.0.uncharge(self.resident);
        let disk = guard.1.uncharge(self.backing);
        debug_assert!(mem && disk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_allocation_outlives_origin_namespace() {
        let origin = Arc::new(RetentionLedger::new(16, 4));
        let weak = Arc::downgrade(&origin);
        let retire_slot = Arc::new(origin.reserve(16, 4).unwrap());
        let snapshot = retire_slot.clone();
        let writer = Arc::new(RetentionLedger::new(8, 8));
        let cow = writer.reserve(8, 8).unwrap();
        drop(origin);
        drop(retire_slot);
        let ledger = weak.upgrade().unwrap();
        assert_eq!(ledger.used(), (16, 4));
        assert!(ledger.reserve(1, 0).is_err());
        drop(snapshot);
        assert_eq!(ledger.used(), (0, 0));
        assert_eq!(writer.used(), (8, 8));
        drop(cow);
        assert_eq!(writer.used(), (0, 0));
    }

    #[test]
    fn abandoned_construction_refunds_only_its_reservation() {
        let origin = Arc::new(RetentionLedger::new(9, 7));
        let live = origin.reserve(2, 3).unwrap();
        let construct = || -> Result<(), QuotaErr> {
            let _payload = origin.reserve(7, 4)?;
            let _metadata = origin.reserve(1, 0)?;
            Ok(())
        };
        assert!(construct().is_err());
        assert_eq!(origin.used(), (2, 3));
        let retry = origin.reserve(7, 4).unwrap();
        drop(live);
        assert_eq!(origin.used(), (7, 4));
        drop(retry);
        assert_eq!(origin.used(), (0, 0));
    }

    #[test]
    fn refusal_leaves_both_counters_unchanged() {
        let origin = Arc::new(RetentionLedger::new(8, 2));
        let payload = origin.reserve(4, 2).unwrap();
        assert!(origin.reserve(4, 1).is_err());
        assert_eq!(origin.used(), (4, 2));
        let metadata = origin.reserve(4, 0).unwrap();
        assert!(origin.reserve(1, 0).is_err());
        assert_eq!(origin.used(), (8, 2));
        drop((metadata, payload));
        assert_eq!(origin.used(), (0, 0));
    }
}
