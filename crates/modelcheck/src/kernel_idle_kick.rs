//! Shuttle: no missed resched kick into tickless idle (K-d).
//!
//! The production run queue (`kernel/src/runq.rs`, path-included) with its
//! `Kicker` hook: `RunQueue::enqueue`, the only way a task becomes runnable
//! (`wake`, `wake_n`, `wake_all`, `expire`, fork, futex unpark all call it),
//! IPIs one idle CPU that can run the task. Each CPU is a Shuttle thread:
//!
//! * idle CPUs run the production idle order: take the scheduler lock,
//!   `pick_next_on`, and on `None` drop the lock and halt. With nothing due
//!   `idle_timer::idle_timer_plan(None, _)` is `IdleTimer::Off` (asserted
//!   below), so only an IPI ends the halt. The LAPIC latches the IPI
//!   (IRR) while IF=0 and `sti; hlt` wakes on it; with IF=1 between the
//!   unlock and `sti; hlt` the handler consumes it and the CPU then halts.
//! * a waker CPU wakes a BSP-pinned task (the session root after a
//!   cross-process `FUTEX_WAKE`) and an ordinary task under the lock.
//!
//! Property: once the waker is done, no CPU is halted with no pending IPI
//! while the run queue has work it could run (a missed kick: with the
//! timer masked it would sleep until an unrelated interrupt).
//!
//! Mutants (must fail): no kicker (the pre-fix `futex_wake_shared`, which
//! enqueued without `kick_idle_aps`), and the AP idle hook run with IF=1
//! (the pre-fix `smp.rs` park loop `sti; hlt` without `cli`).

#[cfg(test)]
mod tests {
    use crate::kernel_runq::runq::{Kicker, RunQueue, WAKE_SEQ, WaitOn};
    use hal::idle_timer::{IdleTimer, idle_timer_plan};
    use shuttle::sync::{Arc, Mutex};
    use shuttle::thread;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    const CPUS: usize = 3;
    /// Per-CPU LAPIC IRR bit for the resched vector.
    static IPI: [AtomicBool; CPUS] = [const { AtomicBool::new(false) }; CPUS];
    /// The waker CPU finished (all later halts are final).
    static DONE: AtomicBool = AtomicBool::new(false);

    fn ipi(cpu: usize) {
        IPI[cpu].store(true, SeqCst);
    }
    fn me() -> usize {
        let t = thread::current();
        t.name()
            .and_then(|n| n.strip_prefix("cpu")?.parse().ok())
            .expect("cpu thread")
    }

    const ROOT: (i64, u64) = (1, 0);
    const T: (i64, u64) = (2, 0);
    const KR: WaitOn = WaitOn::Futex(1, 0x7000);
    const KT: WaitOn = WaitOn::Futex(2, 0x8000);

    #[derive(Clone, Copy)]
    struct Mut {
        kicker: bool,
        if0_idle: bool,
    }

    /// The production idle order of one CPU; returns the task it ran or
    /// `None` when it halted for good.
    fn idle_cpu(rq: &Mutex<RunQueue>, cpu: usize, m: Mut) -> Option<(i64, u64)> {
        loop {
            if let Some(t) = rq.lock().unwrap().pick_next_on(cpu, 0) {
                return Some(t);
            }
            // Lock dropped. IF=1 here (mutant) lets the IPI handler eat the
            // latched kick before the halt.
            if !m.if0_idle {
                thread::yield_now();
                IPI[cpu].store(false, SeqCst);
            }
            assert_eq!(idle_timer_plan(None, 62_500), IdleTimer::Off);
            // `sti; hlt` with the timer masked: only an IPI wakes it.
            loop {
                if IPI[cpu].swap(false, SeqCst) {
                    break;
                }
                if DONE.load(SeqCst) {
                    if IPI[cpu].swap(false, SeqCst) {
                        break;
                    }
                    return None;
                }
                thread::yield_now();
            }
        }
    }

    fn scenario(m: Mut) {
        // `WAKE_SEQ` is one static shared with `kernel_runq`'s models.
        let _g = crate::kernel_runq::tests::serial();
        shuttle::check_pct(
            move || {
                WAKE_SEQ.store(0, SeqCst);
                DONE.store(false, SeqCst);
                for i in &IPI {
                    i.store(false, SeqCst);
                }
                let mut q = RunQueue::new();
                if m.kicker {
                    q.set_kicker(Some(Kicker {
                        ipi,
                        me,
                        online: CPUS,
                    }));
                }
                q.pin_bsp(ROOT);
                q.block(ROOT, &[KR], None);
                q.block(T, &[KT], None);
                let rq = Arc::new(Mutex::new(q));
                let idlers: Vec<_> = (0..2)
                    .map(|c| {
                        let rq = rq.clone();
                        thread::Builder::new()
                            .name(format!("cpu{c}"))
                            .spawn(move || idle_cpu(&rq, c, m))
                            .unwrap()
                    })
                    .collect();
                let rq2 = rq.clone();
                thread::Builder::new()
                    .name("cpu2".into())
                    .spawn(move || {
                        let mut s = rq2.lock().unwrap();
                        s.wake(KR);
                        s.wake(KT);
                        drop(s);
                        DONE.store(true, SeqCst);
                    })
                    .unwrap()
                    .join()
                    .unwrap();
                let ran: Vec<_> = idlers.into_iter().map(|h| h.join().unwrap()).collect();
                let s = rq.lock().unwrap();
                for (c, r) in ran.iter().enumerate() {
                    assert!(
                        r.is_some() || !s.has_work_for(c),
                        "missed kick: cpu{c} halted with no timer while work was runnable for it"
                    );
                }
                assert_eq!(ran[0], Some(ROOT), "BSP-pinned waiter must run on the BSP");
            },
            3000,
            3,
        );
    }

    #[test]
    fn idle_kick_never_missed() {
        scenario(Mut {
            kicker: true,
            if0_idle: true,
        });
    }

    #[test]
    #[should_panic(expected = "missed kick")]
    fn mutant_enqueue_without_kick_misses() {
        scenario(Mut {
            kicker: false,
            if0_idle: true,
        });
    }

    #[test]
    #[should_panic(expected = "missed kick")]
    fn mutant_idle_hook_with_if1_misses() {
        scenario(Mut {
            kicker: true,
            if0_idle: false,
        });
    }
}
