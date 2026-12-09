//! Loom: the production lock-free `ObjLedger` core
//! (`kernel/src/obj_ledger.rs`, path-included, Loom atomics) under every
//! interleaving of concurrent CPUs charging and releasing kernel objects.
//!
//! Properties: a limited charge never commits past `max`; the final count is
//! exactly accepted charges + forced charges - releases (no lost update).

mod ledger_sync {
    pub(crate) use crate::loom_world::spinlock::SpinLock;
    pub(crate) use crate::loom_world::sync::{AtomicU64, Ordering, atomic_op, shim_const_fn};
}
#[path = "../../kernel/src/obj_ledger.rs"]
pub mod obj_ledger;

#[path = "../../kernel/src/obj_admission.rs"]
pub mod obj_admission;

#[cfg(test)]
mod tests {
    use super::obj_ledger::Used;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU64, Ordering};
    use loom::thread;

    // Initially full. No serial position for an admission: before the
    // shrink usage is full, and after the refund the new limit is zero.
    fn shrink_then_refund(admit: fn(&super::obj_admission::Limit, &Used) -> bool) {
        loom::model(move || {
            let ledger = Arc::new((super::obj_admission::Limit::new(1), Used::new()));
            ledger.1.add_forced(1);
            let l = ledger.clone();
            let request = thread::spawn(move || admit(&l.0, &l.1));
            ledger.0.set(0);
            ledger.1.sub(1);
            assert!(!request.join().unwrap(), "no serial position fits");
            assert_eq!(ledger.1.load(), 0);
            ledger.0.set(1);
            assert!(ledger.0.admit(&ledger.1, 1));
            ledger.1.sub(1);
            assert_eq!(ledger.1.load(), 0);
        });
    }

    #[test]
    fn resize_cannot_splice_old_limit_and_refunded_usage() {
        shrink_then_refund(|limit, used| limit.admit(used, 1));
    }

    #[test]
    #[should_panic(expected = "no serial position fits")]
    fn mutant_sample_limit_before_admission() {
        shrink_then_refund(|limit, used| used.try_add(limit.get(), 1));
    }

    /// A counter the race below can drive: the production `Used`, or a raw
    /// atomic for the checker-sanity mutant.
    trait Ctr: Send + Sync + 'static {
        fn mk() -> Self;
        fn get(&self) -> u64;
        fn seed(&self, n: u64);
        fn refund(&self, n: u64);
    }
    impl Ctr for Used {
        fn mk() -> Self {
            Used::new()
        }
        fn get(&self) -> u64 {
            self.load()
        }
        fn seed(&self, n: u64) {
            self.add_forced(n)
        }
        fn refund(&self, n: u64) {
            self.sub(n)
        }
    }
    impl Ctr for AtomicU64 {
        fn mk() -> Self {
            AtomicU64::new(0)
        }
        fn get(&self) -> u64 {
            self.load(Ordering::SeqCst)
        }
        fn seed(&self, n: u64) {
            self.store(n, Ordering::SeqCst);
        }
        fn refund(&self, n: u64) {
            self.fetch_sub(n, Ordering::AcqRel);
        }
    }

    fn try_add_at(u: &Used, max: u64, n: u64) -> bool {
        u.try_add(max, n)
    }

    /// Two workers request equal reservations. Both attempts finish before
    /// the winning reservation is refunded. Fixed max, no concurrent resize.
    fn race<C: Ctr>(base: u64, max: u64, n: u64, add: fn(&C, u64, u64) -> bool) {
        loom::model(move || {
            let used = Arc::new(C::mk());
            used.seed(base);
            let hs: Vec<_> = (0..2)
                .map(|_| {
                    let u = used.clone();
                    thread::spawn(move || add(&u, max, n))
                })
                .collect();
            let wins = hs
                .into_iter()
                .map(|h| h.join().unwrap() as u64)
                .sum::<u64>();
            let fin = used.get();
            assert_eq!(wins, 1, "one reservation must win");
            assert_eq!(fin, base + n);
            assert!(fin <= max);
            used.refund(n);
            assert_eq!(used.get(), base);
        });
    }

    #[test]
    fn concurrent_limited_charges_never_exceed_max() {
        race(0, 3, 2, try_add_at);
        // First charge reaches MAX exactly. The losing retry must reject
        // overflow, not wrap the sum or lose the winning charge.
        race(u64::MAX - 2, u64::MAX, 2, try_add_at);
    }

    /// Both limited reservations stay live until both workers join. Check the
    /// *pair* of admissions against either serial order using wider arithmetic,
    /// then race the matching releases. These are the production Used methods
    /// called by ObjLedger::charge and KObj::drop, not a model of token wiring.
    #[test]
    fn shared_reservations_and_refunds_at_boundaries() {
        let m = u64::MAX;
        for (base, limit, a, b) in [
            (0, 0, 0, 1),
            (2, 1, 0, 1),
            (0, m, m, 1),
            (m - 3, m, 1, 2),
            (m - 2, m, 2, 1),
            (m, m, 0, 1),
        ] {
            loom::model(move || {
                let u = Arc::new(Used::new());
                u.add_forced(base);
                let reserve = |n| {
                    let u = u.clone();
                    thread::spawn(move || u.try_add(limit, n))
                };
                let x = reserve(a);
                let y = reserve(b);
                let got = (x.join().unwrap(), y.join().unwrap());
                let serial = |first: u64, second: u64| {
                    let used = u128::from(base);
                    let max = u128::from(limit);
                    let first_ok = used + u128::from(first) <= max;
                    let held = if first_ok { first } else { 0 };
                    (
                        first_ok,
                        used + u128::from(held) + u128::from(second) <= max,
                    )
                };
                let (yb, xa) = serial(b, a);
                assert!(got == serial(a, b) || got == (xa, yb));
                let held_a = if got.0 { a } else { 0 };
                let held_b = if got.1 { b } else { 0 };
                assert_eq!(u.load(), base + held_a + held_b);
                let other = u.clone();
                let refund = thread::spawn(move || {
                    if got.0 {
                        other.sub(a);
                    }
                });
                if got.1 {
                    u.sub(b);
                }
                refund.join().unwrap();
                assert_eq!(u.load(), base);
            });
        }
    }

    /// Two charges by one requester stay held until the resizer finishes.
    /// Respect per-thread ordering: the resize may precede both admissions,
    /// split them, or follow both. Replay both request orders.
    #[test]
    fn resize_and_two_live_charges_match_a_serial_order() {
        use super::obj_admission::Limit;
        for (old, new) in [(3, 1), (1, 3)] {
            for charges in [[1, 2], [2, 1]] {
                loom::model(move || {
                    let ledger = Arc::new((Limit::new(old), Used::new()));
                    let l = ledger.clone();
                    let resize = thread::spawn(move || l.0.set(new));
                    let got = charges.map(|n| ledger.0.admit(&ledger.1, n));
                    resize.join().unwrap();
                    assert!((0..=2).any(|split| {
                        let mut used = 0;
                        let mut serial = [false; 2];
                        for (i, n) in charges.into_iter().enumerate() {
                            let limit = if i < split { old } else { new };
                            if used + n <= limit {
                                used += n;
                                serial[i] = true;
                            }
                        }
                        serial == got
                    }));
                    let held: u64 = charges
                        .into_iter()
                        .zip(got)
                        .filter(|(_, ok)| *ok)
                        .map(|(n, _)| n)
                        .sum();
                    assert_eq!(ledger.1.load(), held);
                    assert_eq!(ledger.0.get(), new);
                    for (n, ok) in charges.into_iter().zip(got) {
                        if ok {
                            ledger.1.sub(n);
                        }
                    }
                    assert!(ledger.0.admit(&ledger.1, new));
                    ledger.1.sub(new);
                    assert_eq!(ledger.1.load(), 0);
                });
            }
        }
    }

    /// Limited charge racing a forced charge and a release: conservation.
    #[test]
    fn mixed_charge_forced_release_conserves() {
        loom::model(|| {
            let used = Arc::new(Used::new());
            used.add_forced(1);
            let a = {
                let u = used.clone();
                thread::spawn(move || try_add_at(&u, 4, 2))
            };
            let b = {
                let u = used.clone();
                thread::spawn(move || u.add_forced(3))
            };
            used.sub(1);
            let ok = a.join().unwrap();
            b.join().unwrap();
            assert_eq!(used.load(), 3 + if ok { 2 } else { 0 });
        });
    }

    /// Checker sanity: a load/check/store charge (the bug the CAS prevents)
    /// is caught by the same model.
    fn racy_add(used: &AtomicU64, max: u64, n: u64) -> bool {
        let cur = used.load(Ordering::Acquire);
        match crate::quota_step::charge_step(cur, n, max) {
            Some(v) => {
                used.store(v, Ordering::Release);
                true
            }
            None => false,
        }
    }

    #[test]
    #[should_panic(expected = "one reservation must win")]
    fn mutant_load_store_charge_exceeds_max() {
        race(u64::MAX - 2, u64::MAX, 2, racy_add);
    }
}
