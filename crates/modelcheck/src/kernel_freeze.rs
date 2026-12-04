//! Shuttle: snapshot freeze vs tree members running on other CPUs.
//!
//! The production gate `kernel/src/freeze_gate.rs` (path-included) is
//! driven in the order `live_snapshot::freeze(FREEZE_TREE)` uses: under the
//! scheduler lock, while `running_in_tree` reports a descendant current on
//! another CPU, drop the lock and retry; then capture with the lock held.
//! Other CPUs dispatch (parked -> running) and park (running -> parked)
//! tree members only under the same lock, exactly as `ap_dispatch` /
//! `on_cpu` and `switch_out` / `off_cpu` do, and a running member writes a
//! multi-word state outside the lock (user stores).
//!
//! Property (no torn capture): every captured member image is a state the
//! member was in at a park point (all words from the same generation).
//! Mutant: capturing without the gate tears.

#[path = "../../kernel/src/freeze_gate.rs"]
pub mod freeze_gate;

#[cfg(test)]
mod tests {
    use super::freeze_gate::running_in_tree;
    use shuttle::sync::atomic::{AtomicU64, Ordering::SeqCst};
    use shuttle::sync::{Arc, Mutex};
    use shuttle::thread;

    const ROOT: i64 = 1;

    #[derive(Default)]
    struct Sched {
        parked: Vec<(i64, i64)>,
        running: Vec<(i64, i64)>,
    }

    /// One tree member's user memory: two words written one after the other.
    struct Mem {
        a: AtomicU64,
        b: AtomicU64,
    }

    /// A CPU running member `pid` (parent `pp`) `rounds` times.
    fn cpu(s: &Mutex<Sched>, m: &Mem, pid: i64, pp: i64, rounds: u64) {
        for g in 1..=rounds {
            {
                let mut s = s.lock().unwrap();
                let Some(i) = s.parked.iter().position(|e| e.0 == pid) else {
                    return;
                };
                let e = s.parked.remove(i);
                s.running.push(e);
            }
            m.a.store(g, SeqCst);
            m.b.store(g, SeqCst);
            let mut s = s.lock().unwrap();
            let i = s.running.iter().position(|e| e.0 == pid).unwrap();
            let e = s.running.remove(i);
            s.parked.push(e);
            let _ = pp;
        }
    }

    fn scenario(gate: bool) {
        let _g = crate::shuttle_serial();
        shuttle::check_pct(
            move || {
                let s = Arc::new(Mutex::new(Sched {
                    // child 2 of the freezer, grandchild 3 (found through 2).
                    parked: vec![(2, ROOT), (3, 2)],
                    running: vec![(ROOT, 0)],
                }));
                let mems: Arc<Vec<Mem>> = Arc::new(
                    (0..2)
                        .map(|_| Mem {
                            a: AtomicU64::new(0),
                            b: AtomicU64::new(0),
                        })
                        .collect(),
                );
                let cpus: Vec<_> = [(2i64, ROOT), (3, 2)]
                    .into_iter()
                    .enumerate()
                    .map(|(k, (pid, pp))| {
                        let (s, m) = (s.clone(), mems.clone());
                        thread::spawn(move || cpu(&s, &m[k], pid, pp, 2))
                    })
                    .collect();
                // The freezer (CPU 0, `freeze(FREEZE_TREE)`).
                let mut g = s.lock().unwrap();
                while gate
                    && running_in_tree(g.parked.iter().copied(), g.running.iter().copied(), ROOT)
                {
                    drop(g);
                    thread::yield_now();
                    g = s.lock().unwrap();
                }
                for m in mems.iter() {
                    let (a, b) = (m.a.load(SeqCst), m.b.load(SeqCst));
                    assert_eq!(a, b, "torn capture: a member ran during freeze");
                }
                drop(g);
                for c in cpus {
                    c.join().unwrap();
                }
            },
            5000,
            3,
        );
    }

    #[test]
    fn freeze_capture_is_never_torn() {
        scenario(true);
    }

    #[test]
    #[should_panic(expected = "torn capture")]
    fn mutant_freeze_without_gate_tears() {
        scenario(false);
    }
}
