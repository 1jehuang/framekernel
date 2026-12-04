//! Loom: the production lock-free `ObjLedger` core
//! (`kernel/src/obj_ledger.rs`, path-included, Loom atomics) under every
//! interleaving of concurrent CPUs charging and releasing kernel objects.
//!
//! Properties: a limited charge never commits past `max`; the final count is
//! exactly accepted charges + forced charges - releases (no lost update).

mod ledger_sync {
    pub use loom::sync::atomic::{AtomicU64, Ordering};
}
#[path = "../../kernel/src/obj_ledger.rs"]
pub mod obj_ledger;

#[cfg(test)]
mod tests {
    use super::obj_ledger::{add_forced_at, sub_at, try_add_at};
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU64, Ordering};
    use loom::thread;

    /// Two CPUs race limited charges of 2 against max 3 from usage 0:
    /// exactly one wins, usage is 2.
    fn race(add: fn(&AtomicU64, u64, u64) -> bool) {
        loom::model(move || {
            let used = Arc::new(AtomicU64::new(0));
            let hs: Vec<_> = (0..2)
                .map(|_| {
                    let u = used.clone();
                    thread::spawn(move || add(&u, 3, 2))
                })
                .collect();
            let wins = hs
                .into_iter()
                .map(|h| h.join().unwrap() as u64)
                .sum::<u64>();
            let fin = used.load(Ordering::SeqCst);
            assert!(fin <= 3, "limited charges exceeded max: {fin}");
            assert_eq!(fin, 2 * wins, "lost update");
        });
    }

    #[test]
    fn concurrent_limited_charges_never_exceed_max() {
        race(try_add_at);
    }

    /// Limited charge racing a forced charge and a release: conservation.
    #[test]
    fn mixed_charge_forced_release_conserves() {
        loom::model(|| {
            let used = Arc::new(AtomicU64::new(1));
            let a = {
                let u = used.clone();
                thread::spawn(move || try_add_at(&u, 4, 2))
            };
            let b = {
                let u = used.clone();
                thread::spawn(move || add_forced_at(&u, 3))
            };
            sub_at(&used, 1);
            let ok = a.join().unwrap();
            b.join().unwrap();
            assert_eq!(used.load(Ordering::SeqCst), 3 + if ok { 2 } else { 0 });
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
    #[should_panic]
    fn mutant_load_store_charge_exceeds_max() {
        race(racy_add);
    }
}
