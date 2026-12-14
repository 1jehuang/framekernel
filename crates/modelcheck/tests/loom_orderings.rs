//! Loom (C11 weak memory, exhaustive): the production atomic orderings of
//! NVMe requester claims, the TLB shootdown cells (`tlb_protocol::GenCells`) and the THREAD-SMP
//! lease handshake (`kernel/src/lease_handshake.rs`) are enough on their own.
//!
//! The Verus models (`tlb_ack`, `lease_step`) assume sequentially consistent
//! steps. These tests discharge that assumption for the orderings actually
//! used: every model-side access whose ordering is not under test is
//! `Relaxed` (the IPI flag, the TLB/"on root" observations, the deposited
//! image), so the only happens-before edges available are the production
//! ones (and the production locks). `scripts/loom-ordering-mutants.sh`
//! weakens each load-bearing production ordering on a scratch copy and
//! requires these tests to fail.

use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use loom::sync::{Arc, Mutex};
use loom::thread;
use modelcheck::loom_world::lease_handshake::{Lease, Merge};
use modelcheck::loom_world::tlb_protocol::{GenCells, Initiator, Responder, respond, shootdown};

const OLD: u64 = 0x1000;
const NEW: u64 = 0x2000;

/// 2-CPU machine. Unlike `loom_tlb.rs`, the IPI flag and the PTE are
/// `Relaxed`: IPI delivery and page walks contribute no ordering, so a
/// stale fill after the flush is possible unless `GenCells` orders it.
struct Machine {
    pte: AtomicU64,
    req: AtomicU64,
    ack: [AtomicU64; 2],
    tlb1: AtomicU64,
    ipi1: AtomicBool,
}

impl Machine {
    fn new() -> Self {
        Self {
            pte: AtomicU64::new(OLD),
            req: AtomicU64::new(0),
            ack: [AtomicU64::new(0), AtomicU64::new(0)],
            tlb1: AtomicU64::new(0),
            ipi1: AtomicBool::new(false),
        }
    }
    fn cells(&self) -> GenCells<'_> {
        GenCells {
            req: &self.req,
            ack: &self.ack,
        }
    }
}

struct Init<'a>(&'a Machine);

impl Initiator for Init<'_> {
    fn cpus(&self) -> usize {
        2
    }
    fn self_index(&self) -> usize {
        0
    }
    fn is_target(&self, _cpu: usize) -> bool {
        true
    }
    fn local_flush(&mut self, _va: u64) {}
    fn publish(&mut self, generation: u64) {
        self.0.cells().publish(generation)
    }
    fn send_ipi(&mut self, _cpu: usize) {
        self.0.ipi1.store(true, Relaxed);
    }
    fn acked(&self, cpu: usize) -> u64 {
        self.0.cells().acked(cpu)
    }
    fn relax(&mut self) {
        thread::yield_now();
    }
}

struct Resp<'a>(&'a Machine);

impl Responder for Resp<'_> {
    fn read_gen(&mut self) -> u64 {
        self.0.cells().read()
    }
    fn flush_all(&mut self) {
        self.0.tlb1.store(0, Relaxed);
    }
    fn ack(&mut self, cpu: usize, generation: u64) {
        self.0.cells().ack(cpu, generation)
    }
}

fn fill(m: &Machine) {
    m.tlb1.store(m.pte.load(Relaxed), Relaxed);
}

/// CPU1 answers either from the IPI handler (flag seen, no ordering from
/// it) or as a lock waiter polling `GenCells::pending` (`X86Waiter`), then
/// refills from the page table. An acknowledged shootdown leaves no stale
/// translation: needs publish/read and ack/acked to synchronize.
fn tlb_model(waiter: bool) {
    loom::model(move || {
        let m = Arc::new(Machine::new());
        let m1 = m.clone();
        let cpu1 = thread::spawn(move || {
            fill(&m1);
            let go = if waiter {
                m1.cells().pending(1)
            } else {
                m1.ipi1.load(Relaxed)
            };
            if go {
                respond(&mut Resp(&m1), 1);
                fill(&m1);
            }
        });
        m.pte.store(NEW, Relaxed);
        let mut g = 0;
        if shootdown(&mut g, &mut Init(&m), 0x4000, 2) {
            assert_ne!(
                m.tlb1.load(Relaxed),
                OLD,
                "acknowledged shootdown left a stale translation"
            );
        }
        cpu1.join().unwrap();
    });
}

#[test]
fn shootdown_orderings_ipi_path() {
    tlb_model(false);
}

#[test]
fn shootdown_orderings_waiter_path() {
    tlb_model(true);
}

const PID: u64 = 7;
const ROOT: u64 = 0x1000;
const IMAGE: u64 = 42;
const SPINS: usize = 3;

struct World {
    lease: Lease,
    /// Owner process dock (the process context lock).
    dock: Mutex<()>,
    /// Model-side observations, all `Relaxed`.
    on_root: AtomicBool,
    freed: AtomicBool,
    slot: AtomicU64,
}

/// One lessee CPU and one reclaimer, as `kernel_lease` but under weak
/// memory: the reclaimer must not free the root while the lessee is on it,
/// and a deposited image must be visible to it once `settled`.
#[test]
fn lease_orderings() {
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(3);
    b.check(|| {
        let w = Arc::new(World {
            lease: Lease::new(),
            dock: Mutex::new(()),
            on_root: AtomicBool::new(false),
            freed: AtomicBool::new(false),
            slot: AtomicU64::new(0),
        });
        let wl = w.clone();
        let lessee = thread::spawn(move || {
            {
                let _d = wl.dock.lock().unwrap();
                if wl.freed.load(Relaxed) {
                    return Merge::None;
                }
                wl.lease.publish(PID, ROOT);
            }
            wl.on_root.store(true, Relaxed);
            // Bounded spin (Loom needs finite executions): a lessee that
            // never gets out stays on the root; the reclaimer then never
            // frees it either (liveness is the Shuttle model's job).
            let mut r = Merge::Retry;
            for _ in 0..SPINS {
                r = wl.lease.merge_step(
                    || wl.slot.store(IMAGE, Relaxed),
                    || wl.dock.try_lock().is_ok(),
                );
                if r != Merge::Retry {
                    break;
                }
                thread::yield_now();
            }
            if r == Merge::Retry {
                return r;
            }
            wl.on_root.store(false, Relaxed);
            wl.lease.left();
            r
        });
        let got = 'r: {
            let _d = w.dock.lock().unwrap();
            let waited = w.lease.request(ROOT, PID);
            if waited {
                let mut ok = false;
                for _ in 0..SPINS {
                    ok = w.lease.settled(ROOT);
                    if ok {
                        break;
                    }
                    thread::yield_now();
                }
                if !ok {
                    break 'r (false, 0, false); // still waiting: never frees
                }
                w.lease.finish();
            }
            // Teardown frees the root.
            w.freed.store(true, Relaxed);
            assert!(!w.on_root.load(Relaxed), "lease: freed a root a CPU is on");
            (waited, w.slot.load(Relaxed), true)
        };
        let r = lessee.join().unwrap();
        if r == Merge::Slot && got.2 {
            assert!(got.0, "lease: image deposited for no reclaimer");
            assert_eq!(
                got.1, IMAGE,
                "lease: deposited image not visible once settled"
            );
        }
    });
}

use modelcheck::loom_world::sync;
#[path = "../../hal/src/nvme_claim.rs"]
mod nvme_claim;

mod nvme_tests {
    use super::nvme_claim::{acquire, release};
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU64, Ordering::Relaxed};
    use loom::thread;

    #[test]
    fn nvme_quarantine_excludes_two_contenders_during_peer_release() {
        loom::model(|| {
            let word = Arc::new(AtomicU64::new(1 << 63));
            let compete = || {
                let w = word.clone();
                thread::spawn(move || acquire(&w, 1))
            };
            let a = compete();
            let b = compete();
            release(&word, 1 << 63);
            assert_ne!(a.join().unwrap(), b.join().unwrap());
            assert_eq!(word.load(Relaxed), 1);
            assert!(!acquire(&word, 1));
        });
    }

    #[test]
    fn nvme_new_owner_observes_retirement_even_across_peer_rmw() {
        loom::model(|| {
            let state = Arc::new((AtomicU64::new(1), AtomicU64::new(0)));
            let old = state.clone();
            let retiring = thread::spawn(move || {
                old.1.store(42, Relaxed);
                release(&old.0, 1);
            });
            let peer = state.clone();
            let sibling = thread::spawn(move || assert!(acquire(&peer.0, 2)));
            if acquire(&state.0, 1) {
                assert_eq!(state.1.load(Relaxed), 42, "retirement not visible");
            }
            retiring.join().unwrap();
            sibling.join().unwrap();
        });
    }
}
