//! Shuttle: the production cross-process futex waiter table
//! (`kernel/src/linux_abi/futex_shared.rs`, path-included with its real
//! `hal::mm::SpinLock`) driven in the order `tasks::futex_wait` uses for a
//! thread of a multi-threaded process (value check, then `arm_parked`, then
//! park in `futex_parked` and switch threads), against a waker in another
//! process on another CPU (store the word, then `FUTEX_WAKE`).

#[path = "../../kernel/src/linux_abi/futex_shared.rs"]
pub mod futex_shared;

#[cfg(test)]
mod tests {
    use super::futex_shared::SHARED;
    use shuttle::sync::Arc;
    use shuttle::sync::atomic::{AtomicU32, Ordering};
    // `unparked` is written inside the real (non-shuttle) SHARED lock, so it
    // must not be a shuttle yield point or the model deadlocks spinning.
    use std::sync::atomic::AtomicBool;
    use shuttle::thread;

    const KEY: u64 = 0x5000;
    const UADDR: u64 = 0x7000;
    const W: (i64, u64) = (10, 11);
    const WAKER: i64 = 20;

    /// Linux futex guarantee: a waiter that saw the old value and blocked is
    /// woken by a FUTEX_WAKE issued after the word changed. Expected to FAIL
    /// on the current kernel (lost wakeup, see the report in
    /// docs/PROOF-COVERAGE.md); kept as `should_panic` until tasks.rs holds
    /// `SHARED` across the value check and `arm_parked`.
    #[test]
    #[should_panic(expected = "lost wakeup")]
    fn parked_thread_futex_wait_vs_remote_wake() {
        shuttle::check_dfs(
            || {
                SHARED.lock().purge(W.0);
                let word = Arc::new(AtomicU32::new(0));
                let unparked = Arc::new(AtomicBool::new(false));
                let (w2, u2) = (word.clone(), unparked.clone());
                let waker = thread::spawn(move || {
                    w2.store(1, Ordering::SeqCst);
                    SHARED.lock().wake(KEY, 1, WAKER, |_, _, _| {
                        u2.store(true, Ordering::SeqCst);
                        true
                    });
                });
                // tasks::futex_wait, parked-thread path.
                let parked = if SHARED.lock().take_woken(W.0, W.1) {
                    false
                } else if word.load(Ordering::SeqCst) != 0 {
                    SHARED.lock().cancel(W.0, W.1);
                    false // EAGAIN
                } else {
                    SHARED.lock().arm_parked(W.0, W.1, KEY, UADDR);
                    true // pushed to futex_parked; SwitchThread
                };
                waker.join().unwrap();
                assert!(
                    !parked || unparked.load(Ordering::SeqCst),
                    "lost wakeup: waiter parked after the word changed and the wake found no waiter"
                );
            },
            None,
        );
    }

    /// Proposed fix order (Linux's: enqueue, then read the word): `arm_parked`
    /// first, then re-read the word and `cancel` + EAGAIN if it changed.
    /// Exhaustive DFS finds no lost wakeup.
    #[test]
    fn parked_thread_futex_wait_arm_then_recheck_is_sound() {
        shuttle::check_dfs(
            || {
                SHARED.lock().purge(W.0);
                let word = Arc::new(AtomicU32::new(0));
                let unparked = Arc::new(AtomicBool::new(false));
                let (w2, u2) = (word.clone(), unparked.clone());
                let waker = thread::spawn(move || {
                    w2.store(1, Ordering::SeqCst);
                    SHARED.lock().wake(KEY, 1, WAKER, |_, _, _| {
                        u2.store(true, Ordering::SeqCst);
                        true
                    });
                });
                let parked = if SHARED.lock().take_woken(W.0, W.1) {
                    false
                } else {
                    SHARED.lock().arm_parked(W.0, W.1, KEY, UADDR);
                    if word.load(Ordering::SeqCst) != 0 {
                        SHARED.lock().cancel(W.0, W.1);
                        false
                    } else {
                        true
                    }
                };
                waker.join().unwrap();
                assert!(!parked || unparked.load(Ordering::SeqCst), "lost wakeup");
            },
            None,
        );
    }
}
