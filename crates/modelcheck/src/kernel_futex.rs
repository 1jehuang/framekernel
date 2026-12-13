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
    use super::futex_shared::Table;
    use hal::mm::SpinLock;
    static SHARED: SpinLock<Table> = SpinLock::new(Table::new());
    use shuttle::sync::Arc;
    use shuttle::sync::atomic::{AtomicU32, Ordering};
    // `unparked` is written inside the real (non-shuttle) SHARED lock, so it
    // must not be a shuttle yield point or the model deadlocks spinning.
    use shuttle::thread;
    use std::sync::atomic::AtomicBool;

    /// `SHARED` is one process-wide static; tests must not share it.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::shuttle_serial()
    }

    const KEY: u32 = 0x5000;
    const UADDR: u64 = 0x7000;
    const W: (i64, u64) = (10, 11);
    const WAKER: i64 = 20;

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Out {
        /// Returned 0 (woken).
        Woken,
        /// Returned EAGAIN.
        Again,
        /// Parked / blocked waiting for the wake.
        Asleep,
    }

    /// `tasks::futex_wait` for a non-PRIVATE word. `parked`: thread of a
    /// multi-threaded process (`arm_parked`, then SwitchThread); else the
    /// single-thread path (`arm`, then block). `recheck`/`exact` select the
    /// fixed order (re-read after arming; report a counted wake as 0).
    fn wait(word: &AtomicU32, parked: bool, recheck: bool, exact: bool) -> Out {
        if SHARED.lock().take_woken(W.0, W.1) {
            return Out::Woken;
        }
        if word.load(Ordering::SeqCst) != 0 {
            SHARED.lock().cancel(W.0, W.1);
            return Out::Again;
        }
        if parked {
            SHARED.lock().arm_parked(W.0, W.1, KEY.into(), UADDR);
        } else {
            SHARED.lock().arm(W.0, W.1, KEY.into());
        }
        if recheck && word.load(Ordering::SeqCst) != 0 {
            let mut t = SHARED.lock();
            if exact {
                return if t.cancel_or_woken(W.0, W.1) {
                    Out::Woken
                } else {
                    Out::Again
                };
            }
            t.cancel(W.0, W.1);
            return Out::Again;
        }
        Out::Asleep
    }

    /// One waiter vs one FUTEX_WAKE(1) from another process that first
    /// stores the new word. Linux guarantees: (1) a waiter left asleep was
    /// chosen by the wake; (2) a wake that counted the waiter is not
    /// swallowed by an EAGAIN return.
    fn scenario(parked: bool, recheck: bool, exact: bool) {
        let _g = serial();
        shuttle::check_dfs(
            move || {
                SHARED.lock().purge(W.0);
                let word = Arc::new(AtomicU32::new(0));
                let unparked = Arc::new(AtomicBool::new(false));
                let (w2, u2) = (word.clone(), unparked.clone());
                let waker = thread::spawn(move || {
                    w2.store(1, Ordering::SeqCst);
                    SHARED.lock().wake(KEY.into(), 1, WAKER, |_, _, _| {
                        u2.store(true, Ordering::SeqCst);
                        true
                    })
                });
                let out = wait(&word, parked, recheck, exact);
                let n = waker.join().unwrap();
                // Single-thread path: the block loop re-enters futex_wait,
                // whose take_woken consumes the mark.
                let woken = if parked {
                    unparked.load(Ordering::SeqCst)
                } else {
                    out == Out::Asleep && SHARED.lock().take_woken(W.0, W.1)
                };
                assert!(
                    out != Out::Asleep || woken,
                    "lost wakeup: waiter asleep after the word changed and the wake missed it"
                );
                assert!(
                    !(n == 1 && out == Out::Again),
                    "swallowed wake: FUTEX_WAKE counted the waiter but it returned EAGAIN"
                );
            },
            None,
        );
    }

    /// Production order, both paths.
    #[test]
    fn parked_thread_futex_wait_is_sound() {
        scenario(true, true, true);
    }

    #[test]
    fn single_thread_futex_wait_is_sound() {
        scenario(false, true, true);
    }

    /// Mutations: the pre-fix orders (found by this checker).
    #[test]
    #[should_panic(expected = "lost wakeup")]
    fn parked_check_then_arm_loses_wakeup() {
        scenario(true, false, false);
    }

    #[test]
    #[should_panic(expected = "lost wakeup")]
    fn single_check_then_arm_loses_wakeup() {
        scenario(false, false, false);
    }

    #[test]
    #[should_panic(expected = "swallowed wake")]
    fn parked_recheck_with_plain_cancel_swallows_wake() {
        scenario(true, true, false);
    }

    #[test]
    #[should_panic(expected = "swallowed wake")]
    fn single_recheck_with_plain_cancel_swallows_wake() {
        scenario(false, true, false);
    }
}
