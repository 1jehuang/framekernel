//! Shuttle: the production cross-CPU signal mailbox
//! (`kernel/src/sigmail.rs`, path-included) driven the way `tasks.rs` uses
//! it. A sender on one CPU, holding the scheduler lock, either posts to the
//! target directly (target parked) or queues mail (target current on
//! another CPU). The target's CPU polls at syscall return
//! (`poll_remote_signals`: lock-free `may_have_mail` hint, then `take` under
//! the lock) and takes mail again when it parks (`off_cpu`), which for a
//! blocking call such as `pause(2)` re-issues the call if anything arrived.
//!
//! Properties: every signal sent is delivered exactly once by the time the
//! target has parked (no loss, no duplicate), and a `pause` that parks with
//! a signal racing it is re-issued instead of sleeping forever.

#[path = "../../kernel/src/sigmail.rs"]
pub mod sigmail;

#[cfg(test)]
mod tests {
    use super::sigmail::{SigMail, may_have_mail};
    use shuttle::sync::{Arc, Mutex};
    use shuttle::thread;

    /// `PENDING` is one process-wide static; tests must not share it.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        crate::shuttle_serial()
    }

    static HINT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
    const PID: i64 = 10;
    const SIGUSR1: u64 = 1 << 9;
    const SIGTERM: u64 = 1 << 14;

    /// Scheduler state the model needs: the mailbox, whether the target is
    /// current on its CPU, and its delivered (posted) signals.
    struct Sched {
        mail: SigMail,
        running: bool,
        delivered: Vec<u64>,
    }

    /// `tasks::kill` for a non-SIGKILL signal.
    fn send(s: &Mutex<Sched>, bit: u64) {
        let mut g = s.lock().unwrap();
        if g.running {
            g.mail.post_signal(PID, bit);
        } else {
            g.delivered.push(bit);
        }
    }

    fn deliver(g: &mut Sched, use_mail: bool) -> bool {
        let m = if use_mail {
            g.mail.take(PID)
        } else {
            Default::default()
        };
        let mut bits = m.sigs;
        while bits != 0 {
            g.delivered.push(1 << bits.trailing_zeros());
            bits &= bits - 1;
        }
        m.sigs != 0
    }

    /// Target: one syscall return (`poll_remote_signals`), then `pause`
    /// parks (`switch_out` -> `off_cpu`). `take_on_park = false` is the
    /// mutation that only polls at syscall return. Returns whether `pause`
    /// was re-issued because a signal raced the park.
    fn target(s: &Mutex<Sched>, take_on_park: bool) -> bool {
        if may_have_mail(&HINT) {
            deliver(&mut s.lock().unwrap(), true);
        }
        let mut g = s.lock().unwrap();
        let raced = deliver(&mut g, take_on_park);
        g.running = false;
        raced
    }

    fn scenario(take_on_park: bool) {
        let _g = serial();
        shuttle::check_dfs(
            move || {
                let s = Arc::new(Mutex::new(Sched {
                    mail: SigMail::scheduler(&HINT),
                    running: true,
                    delivered: Vec::new(),
                }));
                s.lock().unwrap().mail.clear();
                let senders: Vec<_> = [SIGUSR1, SIGTERM]
                    .into_iter()
                    .map(|b| {
                        let s2 = s.clone();
                        thread::spawn(move || send(&s2, b))
                    })
                    .collect();
                let _reissued = target(&s, take_on_park);
                for t in senders {
                    t.join().unwrap();
                }
                let g = s.lock().unwrap();
                let mut d = g.delivered.clone();
                d.sort();
                assert_eq!(
                    d,
                    [SIGUSR1, SIGTERM],
                    "lost or duplicated signal: delivered {d:?}"
                );
                assert_eq!(
                    g.mail.queued(),
                    0,
                    "lost signal: mail left queued after park"
                );
                assert!(
                    !may_have_mail(&HINT),
                    "PENDING hint out of sync with the mailbox"
                );
            },
            None,
        );
    }

    /// Production protocol: poll at syscall return + take on park.
    #[test]
    fn cross_cpu_signals_delivered_exactly_once() {
        scenario(true);
    }

    /// Mutation: not taking mail on park strands a signal sent between the
    /// last syscall-return poll and the park (a `pause` would sleep forever).
    #[test]
    #[should_panic(expected = "lost")]
    fn signal_mail_not_taken_on_park_is_lost() {
        scenario(false);
    }
}
