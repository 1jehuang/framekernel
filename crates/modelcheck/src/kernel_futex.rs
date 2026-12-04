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
    use shuttle::thread;
    use std::sync::atomic::AtomicBool;

    /// `SHARED` is one process-wide static; tests must not share it.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    const KEY: u64 = 0x5000;
    const UADDR: u64 = 0x7000;
    const W: (i64, u64) = (10, 11);
    const WAKER: i64 = 20;

    /// Production order (tasks::futex_wait, multi-threaded process): value
    /// check, `arm_parked`, re-read + `cancel`/EAGAIN, park. The former
    /// check-then-arm order lost wakeups (found here, fixed in tasks.rs).
    #[test]
    fn parked_thread_futex_wait_arm_then_recheck_is_sound() {
        let _g = serial();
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
                } else if word.load(Ordering::SeqCst) != 0 {
                    SHARED.lock().cancel(W.0, W.1);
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

    /// Production order, single-thread process: take_woken, value check,
    /// `arm`, re-read + `cancel`/EAGAIN, block; on wake the block loop
    /// re-enters futex_wait whose take_woken returns 0. A blocked waiter must
    /// end up marked woken.
    #[test]
    fn single_thread_futex_wait_vs_remote_wake() {
        let _g = serial();
        shuttle::check_dfs(
            || {
                SHARED.lock().purge(W.0);
                let word = Arc::new(AtomicU32::new(0));
                let w2 = word.clone();
                let waker = thread::spawn(move || {
                    w2.store(1, Ordering::SeqCst);
                    SHARED.lock().wake(KEY, 1, WAKER, |_, _, _| unreachable!());
                });
                let blocked = if SHARED.lock().take_woken(W.0, W.1) {
                    false
                } else if word.load(Ordering::SeqCst) != 0 {
                    SHARED.lock().cancel(W.0, W.1);
                    false
                } else {
                    SHARED.lock().arm(W.0, W.1, KEY);
                    if word.load(Ordering::SeqCst) != 0 {
                        SHARED.lock().cancel(W.0, W.1);
                        false
                    } else {
                        true
                    }
                };
                waker.join().unwrap();
                assert!(
                    !blocked || SHARED.lock().take_woken(W.0, W.1),
                    "lost wakeup: blocked waiter never marked woken"
                );
            },
            None,
        );
    }

    /// The pre-fix single-thread order (no re-check after `arm`) also loses
    /// the wakeup; kept so the checker keeps proving the re-check is needed.
    #[test]
    #[should_panic(expected = "lost wakeup")]
    fn single_thread_without_recheck_loses_wakeup() {
        let _g = serial();
        shuttle::check_dfs(
            || {
                SHARED.lock().purge(W.0);
                let word = Arc::new(AtomicU32::new(0));
                let w2 = word.clone();
                let waker = thread::spawn(move || {
                    w2.store(1, Ordering::SeqCst);
                    SHARED.lock().wake(KEY, 1, WAKER, |_, _, _| unreachable!());
                });
                let blocked = if SHARED.lock().take_woken(W.0, W.1) {
                    false
                } else if word.load(Ordering::SeqCst) != 0 {
                    false
                } else {
                    SHARED.lock().arm(W.0, W.1, KEY);
                    true
                };
                waker.join().unwrap();
                assert!(
                    !blocked || SHARED.lock().take_woken(W.0, W.1),
                    "lost wakeup: blocked waiter never marked woken"
                );
            },
            None,
        );
    }
}
