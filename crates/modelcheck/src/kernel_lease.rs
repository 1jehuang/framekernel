//! Shuttle: the THREAD-SMP lease reclaim handshake (`WANT` / `SLOT` /
//! `HELD`).
//!
//! The production protocol `kernel/src/lease_handshake.rs` is
//! path-included. The model drives it in the order
//! `linux_abi::tasks::lease` uses:
//!
//! * a lessee CPU publishes a lease under the owner's dock, runs on the
//!   leased root, then hands back with `merge_step`. The ordinary path
//!   takes the dock then `SCHED` with `try_lock` only. The lessee answers
//!   recall by itself (its tick) or never (a Ring 3 spin until recalled,
//!   modeled as "keep running until `want`").
//! * a reclaimer (exit / exec / kill teardown) takes the dock, then
//!   `SCHED`, runs `request` / wait for `settled` / `finish`, takes the
//!   slot, and then frees the root.
//!
//! Properties: the lessee is never on the root once freeing started
//! (use-after-free of the mm), the thread image ends either put back or in
//! the slot taken by the reclaimer (never lost), and no schedule deadlocks
//! (Shuttle reports a deadlock when every thread is blocked; spin waits
//! yield and are bounded by the iteration budget).
//!
//! Mutants (must fail): `left` before leaving the root, a blocking `SCHED`
//! lock in the hand-back (deadlock against a reclaimer holding it), the
//! reclaimer not waiting for `settled`, and publishing after the dock is
//! released (the reclaimer misses the lease).

#[path = "../../kernel/src/lease_handshake.rs"]
pub mod lease_handshake;

pub mod sync {
    pub use crate::shuttle_world::sync::*;
}

#[cfg(test)]
mod tests {
    use super::lease_handshake::{Lease, Merge};
    use shuttle::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    use shuttle::sync::{Arc, Mutex};
    use shuttle::thread;

    const PID: u64 = 7;
    const ROOT: u64 = 0x1000;

    #[derive(Clone, Copy, Default)]
    struct Mut {
        left_early: bool,
        blocking_sched: bool,
        no_wait: bool,
        publish_late: bool,
    }

    struct World {
        lease: Lease,
        /// Owner process dock (the process context lock).
        dock: Mutex<()>,
        /// `SCHED`.
        sched: Mutex<()>,
        /// The lessee CPU is on the leased root.
        on_root: AtomicBool,
        /// The root has been freed (0: live, 1: freeing started).
        freed: AtomicBool,
        /// Where the image ended: 1 put back, 2 slot.
        put_back: AtomicU64,
        slot: Mutex<Option<u64>>,
        /// The image the reclaimer took from the slot.
        reclaimed: AtomicU64,
        /// The lessee published (or chose not to lease).
        started: AtomicBool,
    }

    fn lessee(w: &World, m: Mut) {
        {
            let _d = w.dock.lock().unwrap();
            // Under the dock the process is still live.
            if w.freed.load(SeqCst) {
                w.started.store(true, SeqCst);
                return;
            }
            {
                let _s = w.sched.lock().unwrap();
            }
            if !m.publish_late {
                w.lease.publish(PID, ROOT);
            }
        }
        if m.publish_late {
            w.lease.publish(PID, ROOT);
        }
        w.started.store(true, SeqCst);
        // Enter the root (CR3 load) and run Ring 3 until a kernel entry.
        w.on_root.store(true, SeqCst);
        assert!(!w.freed.load(SeqCst), "entered a freed root");
        // Either a tick/syscall merges now, or it spins until recalled.
        let ticks = 2;
        for _ in 0..ticks {
            if w.lease.want.load(SeqCst) {
                break;
            }
            assert!(!w.freed.load(SeqCst), "ran on a freed root");
            thread::yield_now();
        }
        loop {
            let r = w.lease.merge_step(
                || *w.slot.lock().unwrap() = Some(42),
                || {
                    if m.blocking_sched {
                        let _d = w.dock.lock().unwrap();
                        let _s = w.sched.lock().unwrap();
                        w.put_back.store(1, SeqCst);
                        return true;
                    }
                    let Ok(_d) = w.dock.try_lock() else {
                        return false;
                    };
                    let Ok(_s) = w.sched.try_lock() else {
                        return false;
                    };
                    w.put_back.store(1, SeqCst);
                    true
                },
            );
            match r {
                Merge::Retry => thread::yield_now(),
                Merge::Slot => {
                    w.put_back.store(2, SeqCst);
                    break;
                }
                _ => break,
            }
        }
        // Back in `ap_dispatch`: switch to the kernel root, then `left`.
        if m.left_early {
            w.lease.left();
            thread::yield_now();
            assert!(!w.freed.load(SeqCst), "on a freed root");
            w.on_root.store(false, SeqCst);
        } else {
            assert!(!w.freed.load(SeqCst), "on a freed root");
            w.on_root.store(false, SeqCst);
            w.lease.left();
        }
    }

    fn reclaimer(w: &World, m: Mut) {
        let _d = w.dock.lock().unwrap();
        let _s = w.sched.lock().unwrap();
        if w.lease.request(ROOT, PID) {
            if !m.no_wait {
                while !w.lease.settled(ROOT) {
                    thread::yield_now();
                }
            }
            w.lease.finish();
            if let Some(v) = w.slot.lock().unwrap().take() {
                w.reclaimed.store(v, SeqCst);
            }
        }
        // Teardown frees the root.
        w.freed.store(true, SeqCst);
        assert!(!w.on_root.load(SeqCst), "freed a root a CPU is on");
    }

    fn model(m: Mut) {
        let w = Arc::new(World {
            lease: Lease::new(),
            dock: Mutex::new(()),
            sched: Mutex::new(()),
            on_root: AtomicBool::new(false),
            freed: AtomicBool::new(false),
            put_back: AtomicU64::new(0),
            slot: Mutex::new(None),
            reclaimed: AtomicU64::new(0),
            started: AtomicBool::new(false),
        });
        let a = {
            let w = w.clone();
            thread::spawn(move || lessee(&w, m))
        };
        let b = {
            let w = w.clone();
            thread::spawn(move || reclaimer(&w, m))
        };
        a.join().unwrap();
        b.join().unwrap();
        // Never lost: put back by the lessee, or deposited and taken by the
        // reclaimer, or never leased (the process was already gone).
        let pb = w.put_back.load(SeqCst);
        if pb == 2 {
            assert!(
                w.reclaimed.load(SeqCst) == 42 || w.slot.lock().unwrap().is_some(),
                "deposited image lost"
            );
            assert_eq!(w.reclaimed.load(SeqCst), 42, "slot left untaken");
        }
        assert_eq!(w.lease.leased(), 0);
    }

    fn iters() -> usize {
        std::env::var("MODELCHECK_ITERS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2000)
    }

    fn check(m: Mut) {
        let _g = crate::shuttle_serial();
        shuttle::check_pct(move || model(m), iters(), 3);
        shuttle::check_random(move || model(m), iters());
    }

    #[test]
    fn lease_reclaim_handshake() {
        check(Mut::default());
    }

    #[test]
    #[should_panic]
    fn mutant_left_before_leaving_root() {
        check(Mut {
            left_early: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic]
    fn mutant_blocking_sched_in_hand_back() {
        check(Mut {
            blocking_sched: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic]
    fn mutant_reclaim_does_not_wait() {
        check(Mut {
            no_wait: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic]
    fn mutant_publish_after_dock() {
        check(Mut {
            publish_late: true,
            ..Mut::default()
        });
    }
}
