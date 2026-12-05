//! Shuttle: keyed pipe wakes for a multi-fd `poll` (`linux_abi/pipe_wake.rs`).
//!
//! A `poll` on two pipes that finds nothing ready blocks on both pipes'
//! keys (`poll_wait_keys`) through `switch_out`'s `woken_since` check. Each
//! pipe changes on its own CPU: the writer publishes the data, queues the
//! pipe key on its CPU (`PipeGuard` drop) and later drains it under the
//! scheduler lock as `wake(PipeReadable(pipe))` (`drain_pipe_wakes`).
//!
//! Property: once a pipe changed and its writer finished, the poller is not
//! left blocked. Mutants: a wake site dropped for one pipe, and a poller that
//! registers on only its first fd.

#[cfg(test)]
mod tests {
    use crate::kernel_runq::runq::{RunQueue, WaitOn};
    use shuttle::sync::atomic::{AtomicU32, AtomicU64, Ordering};
    use shuttle::sync::{Arc, Mutex};
    use shuttle::thread;

    const T: (i64, u64) = (10, 0);
    const IO: WaitOn = WaitOn::PipeReadable(0);
    const K: [WaitOn; 2] = [WaitOn::PipeReadable(0x1000), WaitOn::PipeReadable(0x2000)];

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum Out {
        Saw,
        Reissued,
        Blocked,
    }

    /// The model's `runq::WAKE_SEQ` mirror (the production static is shared
    /// with unserialized `runq` unit tests compiled into this crate): bumped
    /// with every `wake`, under the lock, as `note_wake` does.
    fn wake(s: &mut RunQueue, seq: &AtomicU64, k: WaitOn) {
        s.wake(k);
        seq.fetch_add(1, Ordering::SeqCst);
    }

    fn poll(
        rq: &Mutex<RunQueue>,
        seq: &AtomicU64,
        data: &[Arc<AtomicU32>; 2],
        register_all: bool,
    ) -> Out {
        let since = seq.load(Ordering::SeqCst);
        if data.iter().any(|d| d.load(Ordering::SeqCst) != 0) {
            return Out::Saw;
        }
        let keys: &[WaitOn] = if register_all { &K } else { &K[..1] };
        let mut s = rq.lock().unwrap();
        let raced = s.woken_since(keys, since);
        // `switch_out` still wakes the global IO key; keyed pollers ignore it.
        wake(&mut s, seq, IO);
        if raced {
            return Out::Reissued;
        }
        s.block(T, keys, None);
        Out::Blocked
    }

    /// `writers[i]`: pipe i changes. `drop_wake`: pipe 1's wake site is gone.
    fn scenario(writers: [bool; 2], drop_wake: bool, register_all: bool) {
        let _g = crate::shuttle_serial();
        let body = move || {
            let seq = Arc::new(AtomicU64::new(0));
            let rq = Arc::new(Mutex::new(RunQueue::new()));
            rq.lock().unwrap().enqueue(T);
            let data = [Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0))];
            let mut hs = Vec::new();
            for i in (0..2).filter(|&i| writers[i]) {
                let (rq2, d, seq2) = (rq.clone(), data[i].clone(), seq.clone());
                hs.push(thread::spawn(move || {
                    d.store(1, Ordering::SeqCst);
                    // Queued on this CPU, drained at syscall exit
                    // (the lock acquisition below is the preemption point).
                    let pending = vec![K[i]];
                    if !(drop_wake && i == 1) {
                        let mut s = rq2.lock().unwrap();
                        for k in pending {
                            wake(&mut s, &seq2, k);
                        }
                    }
                }));
            }
            let out = poll(&rq, &seq, &data, register_all);
            for h in hs {
                h.join().unwrap();
            }
            let blocked = rq.lock().unwrap().is_blocked(T);
            assert!(
                !(out == Out::Blocked && blocked),
                "lost wakeup: poller left blocked after a polled pipe changed"
            );
        };
        // One writer: exhaustive. Two writers: the DFS space is too large
        // for CI, so a PCT search (depth 3 covers the check/drain/block race).
        if writers == [true, true] {
            shuttle::check_pct(body, 20_000, 3);
        } else {
            shuttle::check_dfs(body, None);
        }
    }

    #[test]
    fn keyed_poll_no_lost_wakeup_either_pipe() {
        scenario([true, false], false, true);
        scenario([false, true], false, true);
    }

    #[test]
    fn keyed_poll_no_lost_wakeup_both_pipes() {
        scenario([true, true], false, true);
    }

    /// Mutation: pipe 1's state change never wakes its key.
    #[test]
    #[should_panic(expected = "lost wakeup")]
    fn dropped_wake_site_loses_wakeup() {
        scenario([false, true], true, true);
    }

    /// Mutation: the poller registers only on its first fd.
    #[test]
    #[should_panic(expected = "lost wakeup")]
    fn registering_one_key_loses_wakeup() {
        scenario([false, true], false, false);
    }
}
