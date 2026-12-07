use core::sync::atomic::{AtomicU64, Ordering};

/// Store the last issued ID so MAX is usable and exhaustion stays sticky.
pub(super) struct NamespaceIds(AtomicU64);

impl NamespaceIds {
    pub(super) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub(super) fn allocate(&self) -> Option<u64> {
        let mut last = self.0.load(Ordering::Relaxed);
        loop {
            let next = last.checked_add(1)?;
            match self
                .0
                .compare_exchange(last, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Some(next),
                Err(actual) => last = actual,
            }
        }
    }

    pub(super) fn reset(&self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_thaw_namespace_exhaustion_is_sticky_until_reset() {
        let ids = NamespaceIds(AtomicU64::new(u64::MAX - 1));
        assert_eq!(ids.allocate(), Some(u64::MAX));
        assert_eq!(ids.allocate(), None);
        assert_eq!(ids.allocate(), None);
        ids.reset();
        assert_eq!(ids.allocate(), Some(1));
    }
}

#[cfg(kani)]
#[kani::proof]
fn namespace_allocation_strictly_advances_or_stays_exhausted() {
    let last: u64 = kani::any();
    let ids = NamespaceIds(AtomicU64::new(last));
    match ids.allocate() {
        Some(id) => {
            assert!(id > last);
            assert_eq!(ids.0.load(Ordering::Relaxed), id);
        }
        None => {
            assert_eq!(last, u64::MAX);
            assert_eq!(ids.0.load(Ordering::Relaxed), last);
        }
    }
}
