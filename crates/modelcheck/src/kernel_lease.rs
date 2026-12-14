//! Shuttle: the THREAD-SMP lease reclaim handshake (`WANT` / `SLOT` /
//! `HELD`).
//!
//! The production protocol `kernel/src/lease_handshake.rs` is
//! path-included alongside the production `root_drain` record helpers.
//! The model drives them in the order
//! `linux_abi::tasks::lease` uses:
//!
//! * a lessee CPU publishes a lease under the dock and `SCHED`, runs on the
//!   leased root, then hands back with `merge_step`. The ordinary path
//!   takes the dock then `SCHED` with `try_lock` only. The lessee answers
//!   recall by itself (its tick) or never (a Ring 3 spin until recalled,
//!   modeled as "keep running until `want`").
//! * a reclaimer (exit / exec / kill teardown) optionally takes the dock, then
//!   `SCHED`, runs `request` / wait for `settled` / `finish`, takes the
//!   slot, and then frees the root.
//!
//! Two lessee CPUs lease sibling threads of one process, as on bare
//! metal. Properties: no lessee is ever on the root once freeing started
//! (use-after-free of the mm), the thread image ends either put back or in
//! the slot taken by the reclaimer (never lost), and no schedule deadlocks
//! (Shuttle reports a deadlock when every thread is blocked; spin waits
//! yield and are bounded by the iteration budget).
//!
//! Mutants (must fail): `left` before leaving the root, a blocking `SCHED`
//! lock in the hand-back (deadlock against a reclaimer holding it), the
//! reclaimer not waiting for `settled`, and publishing after the dock is
//! released, or after `SCHED` alone is released (a parked reclaimer misses it).

#[path = "../../kernel/src/lease_handshake.rs"]
pub mod lease_handshake;

pub mod sync {
    pub use crate::shuttle_world::sync::*;
}

#[cfg(test)]
use super::root_drain;

#[cfg(test)]
mod tests {
    use super::lease_handshake::{Lease, Merge};
    use super::root_drain;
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
        sched_only: bool,
        after_sched: bool,
        omit_record: bool,
        replay_batch: bool,
        wrong_claim: bool,
        sample_peer: bool,
    }

    /// Lessee CPUs (each leasing a sibling thread of the same process).
    const N: usize = 2;

    struct SavedThread(u64);

    impl root_drain::Record for SavedThread {
        fn saved_tid(&self) -> u64 {
            self.0
        }
    }

    // Separate current-on projection, not reconstructed from the record
    // vector. One fixed nonzero epoch, one assignment per lessee CPU.
    #[derive(Default)]
    struct Scheduler {
        saved: Vec<(usize, SavedThread)>,
        current: [Option<(i64, u64)>; N],
    }

    impl Scheduler {
        fn retire(&mut self, cpu: usize, tid: u64, sample_peer: bool) {
            let sample = if sample_peer { cpu ^ 1 } else { cpu };
            assert!(
                root_drain::owns_completion(1, 1, self.current[sample], PID as i64, tid),
                "unbacked current claim"
            );
            self.current[cpu] = None;
        }
    }

    struct World {
        lease: [Lease; N],
        /// Owner process dock (the process context lock).
        dock: Mutex<()>,
        /// Projection of one owner's saved records in the SCHED window.
        /// This adds no lock or scheduling point to the handshake.
        sched: Mutex<Scheduler>,
        /// Each lessee CPU is on the leased root.
        on_root: [AtomicBool; N],
        // Diagnostic edges for the blocking-hand-back mutant only.
        needs_dock: [AtomicBool; N],
        waiting_for_left: [AtomicBool; N],
        /// The root has been freed (0: live, 1: freeing started).
        freed: AtomicBool,
        /// Where the image ended: 1 put back, 2 slot.
        put_back: [AtomicU64; N],
        slot: [Mutex<Option<u64>>; N],
        /// The image the reclaimer took from each slot.
        reclaimed: [AtomicU64; N],
    }

    fn restore(records: &mut Vec<(usize, SavedThread)>, cpu: usize, tid: u64) {
        // Both the owner and the returning lease belong to the one modeled PID.
        let saved = root_drain::take_record(records, PID as i64, PID as i64, cpu, tid)
            .expect("missing lease record");
        assert_eq!(saved.0, tid);
        assert!(!records.iter().any(|(c, t)| *c == cpu || t.0 == tid));
    }

    fn lessee(w: &World, m: Mut, i: usize) {
        {
            let _d = w.dock.lock().unwrap();
            {
                let mut records = w.sched.lock().unwrap();
                // Revalidate while holding both locks: a parked reclaimer
                // need not acquire the dock to invalidate the old scan.
                if w.freed.load(SeqCst) {
                    return;
                }
                let tid = 42 + i as u64;
                assert!(root_drain::can_lend(&records.saved, i, tid));
                if !m.omit_record {
                    root_drain::append_record(&mut records.saved, i, SavedThread(tid));
                }
                assert!(records.current[i].is_none());
                records.current[i] = Some((PID as i64, if m.wrong_claim { tid ^ 1 } else { tid }));
                if !m.publish_late && !m.after_sched {
                    w.lease[i].publish(PID, ROOT);
                }
            }
            if m.after_sched {
                w.lease[i].publish(PID, ROOT);
            }
        }
        if m.publish_late {
            w.lease[i].publish(PID, ROOT);
        }
        // Enter the root (CR3 load) and run Ring 3 until a kernel entry.
        w.on_root[i].store(true, SeqCst);
        assert!(
            !w.freed.load(SeqCst),
            "lease root lifetime: entered a freed root"
        );
        // Either a tick/syscall merges now, or it spins until recalled.
        let ticks = 2;
        for _ in 0..ticks {
            if w.lease[i].want.load(SeqCst) {
                break;
            }
            assert!(
                !w.freed.load(SeqCst),
                "lease root lifetime: ran on a freed root"
            );
            thread::yield_now();
        }
        loop {
            let r = w.lease[i].merge_step(
                || {
                    let mut slot = w.slot[i].lock().unwrap();
                    assert!(slot.is_none(), "lease slot overwritten");
                    *slot = Some(42 + i as u64);
                },
                || {
                    if m.blocking_sched {
                        w.needs_dock[i].store(true, SeqCst);
                        assert!(!w.waiting_for_left[i].load(SeqCst), "lease wait cycle");
                        let _d = w.dock.lock().unwrap();
                        w.needs_dock[i].store(false, SeqCst);
                        let mut records = w.sched.lock().unwrap();
                        records.retire(i, 42 + i as u64, false);
                        restore(&mut records.saved, i, 42 + i as u64);
                        w.put_back[i].store(1, SeqCst);
                        return true;
                    }
                    let Ok(_d) = w.dock.try_lock() else {
                        return false;
                    };
                    let Ok(mut records) = w.sched.try_lock() else {
                        return false;
                    };
                    records.retire(i, 42 + i as u64, false);
                    restore(&mut records.saved, i, 42 + i as u64);
                    w.put_back[i].store(1, SeqCst);
                    true
                },
            );
            match r {
                Merge::Retry => thread::yield_now(),
                Merge::Slot => {
                    w.put_back[i].store(2, SeqCst);
                    break;
                }
                _ => break,
            }
        }
        // Back in `ap_dispatch`: switch to the kernel root, then `left`.
        if m.left_early {
            w.lease[i].left();
            thread::yield_now();
            assert!(
                !w.freed.load(SeqCst),
                "lease root lifetime: on a freed root"
            );
            w.on_root[i].store(false, SeqCst);
        } else {
            assert!(
                !w.freed.load(SeqCst),
                "lease root lifetime: on a freed root"
            );
            w.on_root[i].store(false, SeqCst);
            w.lease[i].left();
        }
    }

    fn reclaimer(w: &World, m: Mut) {
        let _d = (!m.sched_only).then(|| w.dock.lock().unwrap());
        let mut records = w.sched.lock().unwrap();
        let mut batch = Vec::new();
        // As `lease::reclaim`: flag every CPU first, then wait for each.
        let mine: [bool; N] = core::array::from_fn(|c| w.lease[c].request(ROOT, PID));
        for c in (0..N).filter(|&c| mine[c]) {
            if !m.no_wait {
                while !w.lease[c].settled(ROOT) {
                    if m.blocking_sched {
                        // We hold dock until this particular CPU leaves; that CPU
                        // cannot leave while blocked trying to acquire our dock.
                        w.waiting_for_left[c].store(true, SeqCst);
                        assert!(!w.needs_dock[c].load(SeqCst), "lease wait cycle");
                    }
                    thread::yield_now();
                }
            }
            if m.blocking_sched {
                w.waiting_for_left[c].store(false, SeqCst);
            }
            w.lease[c].finish();
            if let Some(v) = w.slot[c].lock().unwrap().take() {
                records.retire(c, v, m.sample_peer);
                w.reclaimed[c].store(v, SeqCst);
                batch.push((c, v));
            }
        }
        // Simulate recall_into before final shutdown. No record is removed
        // while still waiting for another CPU to settle.
        for (cpu, tid) in batch {
            restore(&mut records.saved, cpu, tid);
            if m.replay_batch {
                restore(&mut records.saved, cpu, tid);
            }
        }
        // Teardown frees the root.
        w.freed.store(true, SeqCst);
        for c in 0..N {
            assert!(
                !w.on_root[c].load(SeqCst),
                "lease root lifetime: freed a root a CPU is on"
            );
        }
    }

    fn model(m: Mut) {
        let w = Arc::new(World {
            lease: core::array::from_fn(|_| Lease::new()),
            dock: Mutex::new(()),
            sched: Mutex::new(Scheduler::default()),
            needs_dock: core::array::from_fn(|_| AtomicBool::new(false)),
            waiting_for_left: core::array::from_fn(|_| AtomicBool::new(false)),
            on_root: core::array::from_fn(|_| AtomicBool::new(false)),
            freed: AtomicBool::new(false),
            put_back: core::array::from_fn(|_| AtomicU64::new(0)),
            slot: core::array::from_fn(|_| Mutex::new(None)),
            reclaimed: core::array::from_fn(|_| AtomicU64::new(0)),
        });
        let mut hs: Vec<_> = (0..N)
            .map(|i| {
                let w = w.clone();
                thread::spawn(move || lessee(&w, m, i))
            })
            .collect();
        hs.push({
            let w = w.clone();
            thread::spawn(move || reclaimer(&w, m))
        });
        for h in hs {
            h.join().unwrap();
        }
        assert!(
            w.sched.lock().unwrap().saved.is_empty(),
            "lease root lifetime: outstanding record"
        );
        assert_eq!(w.sched.lock().unwrap().current, [None; N]);
        // Never lost: put back by the lessee, or deposited and taken by the
        // reclaimer, or never leased (the process was already gone).
        for i in 0..N {
            if w.put_back[i].load(SeqCst) == 2 {
                assert_eq!(
                    w.reclaimed[i].load(SeqCst),
                    42 + i as u64,
                    "deposited image lost"
                );
            } else {
                assert_eq!(w.reclaimed[i].load(SeqCst), 0, "phantom image");
            }
            assert!(w.slot[i].lock().unwrap().is_none());
            assert!(!w.lease[i].want.load(SeqCst));
            assert_eq!(w.lease[i].held.load(SeqCst), 0);
            assert_eq!(w.lease[i].leased(), 0);
        }
    }

    fn check(m: Mut) {
        let n = crate::shuttle_iterations();
        let _g = crate::shuttle_serial();
        shuttle::check_pct(move || model(m), n, 3);
        shuttle::check_random(move || model(m), n);
    }

    #[test]
    fn lease_reclaim_handshake() {
        check(Mut::default());
    }

    // Begin after ordinary restoration releases SCHED. A request can still
    // observe HELD, even after PID clears. Join replaces the wait loop; the
    // reclaimer retains exclusive publication rights until finish.
    fn late_request(clear_on_departure: bool, skip_finish: bool) {
        let _guard = crate::shuttle_serial();
        shuttle::check_dfs(
            move || {
                let lease = Arc::new(Lease::new());
                lease.publish(PID, ROOT);
                let mut request = None;
                let result = lease.merge_step(
                    || unreachable!(),
                    || {
                        let peer = lease.clone();
                        request = Some(thread::spawn(move || peer.request(ROOT, PID)));
                        true
                    },
                );
                assert_eq!(result, Merge::Locked);
                assert_eq!(lease.leased(), 0);
                lease.left();
                if clear_on_departure {
                    lease.want.store(false, SeqCst);
                }
                let requested = request.unwrap().join().unwrap();
                assert!(lease.settled(ROOT));
                assert_eq!(lease.want.load(SeqCst), requested, "late request lost");
                if requested && !skip_finish {
                    lease.finish();
                }
                lease.publish(PID, ROOT);
                assert_eq!(
                    lease.merge_step(|| {}, || true),
                    Merge::Locked,
                    "stale request reused"
                );
                lease.left();
            },
            None,
        );
    }

    #[test]
    fn late_request_before_same_key_reuse() {
        late_request(false, false);
    }

    #[test]
    #[should_panic(expected = "late request lost")]
    fn mutant_departure_clears_request() {
        late_request(true, false);
    }

    #[test]
    #[should_panic(expected = "stale request reused")]
    fn mutant_skip_late_finish() {
        late_request(false, true);
    }

    #[test]
    #[should_panic(expected = "unbacked current claim")]
    fn mutant_publish_peer_tid() {
        check(Mut {
            wrong_claim: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic(expected = "unbacked current claim")]
    fn mutant_sample_peer_slot() {
        check(Mut {
            sample_peer: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic(expected = "missing lease record")]
    fn mutant_publish_without_record() {
        check(Mut {
            omit_record: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic(expected = "missing lease record")]
    fn mutant_replay_captured_image() {
        check(Mut {
            replay_batch: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic(expected = "lease root lifetime:")]
    fn mutant_publish_after_sched_before_dock_release() {
        check(Mut {
            sched_only: true,
            after_sched: true,
            ..Mut::default()
        });
    }

    #[test]
    fn parked_reclaimer_needs_only_sched() {
        check(Mut {
            sched_only: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic(expected = "lease root lifetime:")]
    fn mutant_left_before_leaving_root() {
        check(Mut {
            left_early: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic(expected = "lease wait cycle")]
    fn mutant_blocking_sched_in_hand_back() {
        check(Mut {
            blocking_sched: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic(expected = "lease root lifetime:")]
    fn mutant_reclaim_does_not_wait() {
        check(Mut {
            no_wait: true,
            ..Mut::default()
        });
    }

    #[test]
    #[should_panic(expected = "lease root lifetime:")]
    fn mutant_publish_after_dock() {
        check(Mut {
            publish_late: true,
            ..Mut::default()
        });
    }
}
