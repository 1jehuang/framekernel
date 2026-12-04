//! Shuttle (sequentially consistent schedules): the production per-CPU
//! TLB root set (`tlb_protocol::rootset::{note, prune, holds}` over the
//! production `RootCells`), the `ROOT_SCOPE` soundness invariant.

use modelcheck::shuttle_world::tlb_protocol::{ROOT_SLOTS, RootCells, rootset};
use shuttle::sync::Arc;
use shuttle::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use shuttle::thread;

/// PCT (depth 3) plus uniform random schedules. Iterations scale with
/// `MODELCHECK_ITERS` (default 2000 each) for long runs on the cloud runner.
fn shuttle_check(f: impl Fn() + Send + Sync + 'static) {
    let n: usize = std::env::var("MODELCHECK_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    let f = std::sync::Arc::new(f);
    let g = f.clone();
    shuttle::check_pct(move || g(), n, 3);
    shuttle::check_random(move || f(), n);
}

/// Per-CPU root-set state plus a TLB model: `stale[i]` = this CPU caches a
/// translation of root `ROOTS[i]` filled from the PTE before the remote
/// initiator changed it.
struct Roots {
    slots: [AtomicU64; ROOT_SLOTS],
    ovf: AtomicBool,
    last: AtomicU64,
    cr3: AtomicU64,
    pte_changed: AtomicBool,
    stale: [AtomicBool; 2],
}

const KERNEL: u64 = 0x10_0000;
const R1: u64 = 0x20_0000;
const R2: u64 = 0x30_0000;
const TRACKED: [u64; 2] = [R1, R2];

impl Roots {
    fn new(cur: u64) -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicU64::new(0)),
            ovf: AtomicBool::new(false),
            last: AtomicU64::new(0),
            cr3: AtomicU64::new(cur),
            pte_changed: AtomicBool::new(false),
            stale: std::array::from_fn(|_| AtomicBool::new(false)),
        }
    }
    fn cells(&self) -> RootCells<'_> {
        RootCells {
            slots: &self.slots,
            ovf: &self.ovf,
            last: &self.last,
        }
    }
    /// Page walk under the current CR3 (the walker may run at any time).
    fn fill(&self) {
        let cur = self.cr3.load(Ordering::SeqCst);
        if let Some(i) = TRACKED.iter().position(|&r| r == cur)
            && !self.pte_changed.load(Ordering::SeqCst)
        {
            self.stale[i].store(true, Ordering::SeqCst);
        }
    }
}

/// `Slots` view of a CPU whose shootdown IPI (full flush of every PCID,
/// then `prune`) fires before slot operation number `at`: an interrupt runs
/// to completion between two steps of the interrupted code, never inside
/// one. The page walker fills the TLB at every step.
struct Irq<'a> {
    r: &'a Roots,
    step: std::cell::Cell<usize>,
    at: usize,
}

impl Irq<'_> {
    fn tick(&self) {
        self.r.fill();
        let s = self.step.get();
        self.step.set(s + 1);
        if s == self.at {
            for st in &self.r.stale {
                st.store(false, Ordering::SeqCst);
            }
            // The walker refills between the flush and `prune`.
            self.r.fill();
            let cur = self.r.cr3.load(Ordering::SeqCst);
            rootset::prune(&mut self.r.cells(), cur, KERNEL);
            self.r.fill();
        }
    }
}

impl rootset::Slots for Irq<'_> {
    fn get(&self, i: usize) -> u64 {
        self.tick();
        self.r.cells().get(i)
    }
    fn cas_free(&mut self, i: usize, root: u64) -> bool {
        self.tick();
        self.r.cells().cas_free(i, root)
    }
    fn set(&mut self, i: usize, v: u64) {
        self.tick();
        self.r.cells().set(i, v)
    }
    fn ovf(&self) -> bool {
        self.tick();
        self.r.cells().ovf()
    }
    fn set_ovf(&mut self, v: bool) {
        self.tick();
        self.r.cells().set_ovf(v)
    }
    fn last(&self) -> u64 {
        self.tick();
        self.r.cells().last()
    }
    fn set_last(&mut self, root: u64) {
        self.tick();
        self.r.cells().set_last(root)
    }
}

/// The `ROOT_SCOPE` soundness invariant on real threads and weak memory:
/// a CPU runs `note(R2)` then loads CR3 (the production `write_cr3` order),
/// with its shootdown IPI (flush + `prune`) injected at every step `at` and
/// TLB fills at every step, while a remote initiator changes the PTE and
/// then scans the root set (`holds`) slot by slot. A root the initiator
/// skips must have no stale translation on that CPU.
#[test]
fn rootset_skip_is_sound_against_concurrent_note_and_prune() {
    for at in 0..24 {
        shuttle_check(move || {
            let r = Arc::new(Roots::new(R1));
            rootset::note(&mut r.cells(), R1);
            let rc = r.clone();
            let cpu = thread::spawn(move || {
                let mut s = Irq {
                    r: &rc,
                    step: std::cell::Cell::new(0),
                    at,
                };
                rootset::note(&mut s, R2);
                s.tick();
                rc.cr3.store(R2, Ordering::SeqCst);
                s.tick();
                s.tick();
            });
            r.pte_changed.store(true, Ordering::SeqCst);
            let skipped: Vec<bool> = TRACKED
                .iter()
                .map(|&root| !rootset::holds(&r.cells(), root))
                .collect();
            cpu.join().unwrap();
            for (i, &sk) in skipped.iter().enumerate() {
                assert!(
                    !(sk && r.stale[i].load(Ordering::SeqCst)),
                    "irq at step {at}: initiator skipped root {:#x} but the CPU kept a stale translation of it",
                    TRACKED[i]
                );
            }
        });
    }
}

/// PCID retention (hedgehog's scenario). A CPU runs on R1 and has a TLB entry
/// filled from the old PTE. It switches to R2 with NOFLUSH, so its PCID-tagged
/// R1 entries stay. Its IPI (full flush, then `prune`) fires at some step
/// `at`, possibly dropping R1 from the set. A remote downgrade of R1 changes
/// the PTE and scans `holds(R1)`. The CPU then switches back to R1 (`note`
/// first, then the CR3 load) and keeps walking. A skipped R1 must have no
/// stale translation at the end.
#[test]
fn rootset_pcid_retention_switch_away_and_back() {
    for at in 0..40 {
        shuttle_check(move || {
            let r = Arc::new(Roots::new(R1));
            rootset::note(&mut r.cells(), R1);
            r.fill(); // stale-capable R1 entry before the downgrade
            let rc = r.clone();
            let cpu = thread::spawn(move || {
                let mut s = Irq {
                    r: &rc,
                    step: std::cell::Cell::new(0),
                    at,
                };
                rootset::note(&mut s, R2);
                s.tick();
                rc.cr3.store(R2, Ordering::SeqCst); // NOFLUSH: R1 entries kept
                s.tick();
                rootset::note(&mut s, R1);
                s.tick();
                rc.cr3.store(R1, Ordering::SeqCst);
                s.tick();
                s.tick();
            });
            r.pte_changed.store(true, Ordering::SeqCst);
            let skipped = !rootset::holds(&r.cells(), R1);
            cpu.join().unwrap();
            assert!(
                !(skipped && r.stale[0].load(Ordering::SeqCst)),
                "irq at step {at}: downgrade skipped R1 but the CPU kept a stale R1 translation"
            );
        });
    }
}
