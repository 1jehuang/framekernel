//! Shuttle: the production run queue (`kernel/src/runq.rs`, path-included)
//! driven in the order `tasks::switch_out` uses to block a task, against a
//! waker on another CPU. The waiter snapshots `runq::WAKE_SEQ` at syscall
//! entry (`note_syscall_entry`), checks its condition, then under the
//! scheduler lock asks `woken_since` before `block`; the waker publishes the
//! condition, then takes the lock and calls `wake`.
//!
//! Property (no lost wakeup across CPUs): when both finish, the waiter is
//! never left blocked on a key whose wake it raced with.

#[path = "../../kernel/src/runq.rs"]
pub mod runq;

#[cfg(test)]
pub(crate) mod tests {
    use super::runq::{RunQueue, WAKE_SEQ, WaitOn};
    use shuttle::sync::atomic::{AtomicU32, Ordering};
    use shuttle::sync::{Arc, Mutex};
    use shuttle::thread;

    /// `WAKE_SEQ` is one process-wide static; tests must not share it.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
    pub(crate) fn serial() -> std::sync::MutexGuard<'static, ()> {
        SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    const A: (i64, u64) = (10, 0);
    const KEY: WaitOn = WaitOn::Futex(1, 0x7000);
    /// `tasks::IO`: every `switch_out` wakes it on its own CPU.
    const IO: WaitOn = WaitOn::PipeReadable(0);

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Out {
        /// The condition check saw the waker's store.
        Saw,
        /// `woken_since` reported the race: the syscall is re-issued.
        Reissued,
        /// Blocked in the run queue.
        Blocked,
    }

    /// `note_syscall_entry` + condition check + `switch_out`'s block step.
    /// `check_race = false` is the mutation without the `woken_since` check.
    fn wait(rq: &Mutex<RunQueue>, cond: &AtomicU32, check_race: bool) -> Out {
        let since = WAKE_SEQ.load(std::sync::atomic::Ordering::Acquire);
        if cond.load(Ordering::SeqCst) != 0 {
            return Out::Saw;
        }
        let mut s = rq.lock().unwrap();
        let raced = check_race && s.woken_since(&[KEY], since);
        s.wake(IO);
        if raced {
            return Out::Reissued;
        }
        s.block(A, &[KEY], None);
        Out::Blocked
    }

    fn scenario(check_race: bool, two_wakers: bool) {
        let _g = serial();
        shuttle::check_dfs(
            move || {
                WAKE_SEQ.store(0, std::sync::atomic::Ordering::SeqCst);
                let rq = Arc::new(Mutex::new(RunQueue::new()));
                rq.lock().unwrap().enqueue(A);
                let cond = Arc::new(AtomicU32::new(0));
                let mut wakers = Vec::new();
                for i in 0..(1 + two_wakers as usize) {
                    let (rq2, c2) = (rq.clone(), cond.clone());
                    wakers.push(thread::spawn(move || {
                        if i == 0 {
                            c2.store(1, Ordering::SeqCst);
                            rq2.lock().unwrap().wake(KEY);
                        } else {
                            // Unrelated wake traffic from a third CPU.
                            rq2.lock().unwrap().wake(WaitOn::Sleep);
                        }
                    }));
                }
                let out = wait(&rq, &cond, check_race);
                for w in wakers {
                    w.join().unwrap();
                }
                let blocked = rq.lock().unwrap().is_blocked(A);
                assert!(
                    !(out == Out::Blocked && blocked),
                    "lost wakeup: task left blocked after the condition changed and the wake ran"
                );
            },
            None,
        );
    }

    /// Production order.
    #[test]
    fn runq_block_has_no_lost_wakeup() {
        scenario(true, false);
    }

    /// Production order with unrelated wakes interleaved from a third CPU.
    #[test]
    fn runq_block_no_lost_wakeup_under_unrelated_wakes() {
        scenario(true, true);
    }

    /// Mutation: blocking without `woken_since` loses the wakeup.
    #[test]
    #[should_panic(expected = "lost wakeup")]
    fn runq_block_without_race_check_loses_wakeup() {
        scenario(false, false);
    }
}
