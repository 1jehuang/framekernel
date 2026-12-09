//! Loom: the production `hal::mm::SpinLock` (crates/hal/src/spinlock.rs).

use loom::sync::Arc;
use loom::thread;
use modelcheck::loom_world::spinlock::SpinLock;

/// Mutual exclusion + Acquire/Release visibility: every guard access is a
/// tracked access (LockCell), so any overlap or missing happens-before edge
/// is a Loom data-race failure; lost updates fail the final assert.
#[test]
fn spinlock_mutual_exclusion() {
    loom::model(|| {
        let l = Arc::new(SpinLock::new(0u64));
        let hs: Vec<_> = (0..2)
            .map(|_| {
                let l = l.clone();
                thread::spawn(move || {
                    let mut g = l.lock();
                    *g += 1;
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        assert_eq!(*l.lock(), 2);
    });
}

/// `try_lock` never hands out a second guard while one is live.
#[test]
fn spinlock_try_lock_excludes() {
    loom::model(|| {
        let l = Arc::new(SpinLock::new(0u64));
        let l2 = l.clone();
        let t = thread::spawn(move || {
            if let Some(mut g) = l2.try_lock() {
                *g += 1;
            }
        });
        {
            let mut g = l.lock();
            *g += 10;
        }
        t.join().unwrap();
        let v = *l.lock();
        assert!(v == 10 || v == 11);
    });
}

/// `SpinLockGuard::unlocked` (idle wait releasing the lock): the other
/// thread's update made while released is visible after reacquire, and
/// the reacquired guard is exclusive again.
#[test]
fn spinlock_unlocked_window() {
    loom::model(|| {
        let l = Arc::new(SpinLock::new(0u64));
        let l2 = l.clone();
        let t = thread::spawn(move || {
            *l2.lock() += 1;
        });
        {
            let mut g = l.lock();
            *g += 100;
            g.unlocked(|| {});
            *g += 100;
        }
        t.join().unwrap();
        assert_eq!(*l.lock(), 201);
    });
}

/// A hosted idle callback can unwind. The original guard must again own
/// the lock before control reaches the caller's catch boundary.
#[test]
fn spinlock_reacquires_on_unwind() {
    loom::model(|| {
        let lock = SpinLock::new(0u64);
        let mut guard = lock.lock();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            guard.unlocked(|| {
                *lock.try_lock().expect("idle window must release") = 9;
                panic!("end idle callback");
            });
        }));
        assert!(result.is_err());
        assert!(
            lock.try_lock().is_none(),
            "guard must own lock after unwind"
        );
        assert_eq!(*guard, 9);
        drop(guard);
        assert!(lock.try_lock().is_some());
    });
}
