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
    fn root_drain_preserves_only_peer_namespace() {
        use crate::linux_abi::tasks::{ns_get, ns_put, reseed_tests::empty_sched, task_ns};

        let (mut exiting, mut peer) = (empty_sched(), empty_sched());
        // Same local root PID, charge domain, namespace ID and child PID.
        for s in [&mut exiting, &mut peer] {
            assert!(s.life.adopt(1, 7, 0x1000));
            assert_eq!(
                s.life.snapshots.as_ref().unwrap().namespace_ids.allocate(),
                Some(1)
            );
            ns_get(s, 1);
            s.running[0] = Some((10, 1, false, (1, 3)));
        }
        ns_get(&mut peer, 1);
        let ticket = exiting.life.begin_drain(1).unwrap();
        exiting.finish_root_drain(ticket);
        assert_eq!(task_ns(&exiting, 10), None);
        assert!(exiting.ns_refs.is_empty());
        assert_eq!(task_ns(&peer, 10), Some(1));
        assert_eq!(peer.ns_refs.get(&1), Some(&2));
        assert_eq!(
            peer.life
                .snapshots
                .as_ref()
                .unwrap()
                .namespace_ids
                .allocate(),
            Some(2)
        );

        // Reusing the exiting slot must not consume or release peer references.
        assert!(exiting.life.adopt(1, 7, 0x1000));
        assert_eq!(
            exiting
                .life
                .snapshots
                .as_ref()
                .unwrap()
                .namespace_ids
                .allocate(),
            Some(1)
        );
        ns_put(&mut exiting, 1);
        ns_put(&mut peer, 1);
        assert_eq!(peer.ns_refs.get(&1), Some(&1));
        ns_put(&mut peer, 1);
        assert!(peer.ns_refs.is_empty());
    }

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
