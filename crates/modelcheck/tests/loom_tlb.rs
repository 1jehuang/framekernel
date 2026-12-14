//! Loom: the production TLB shootdown handshake (`tlb_protocol::shootdown`,
//! `respond`, `GenCells` Release/Acquire orderings) with a TLB model.
//!
//! The root-set protocol is checked with Shuttle (`shuttle_tlb.rs`): it
//! relies on SeqCst store->load ordering (store-buffering shape), which Loom
//! models as AcqRel and so reports spurious violations.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::thread;
use modelcheck::loom_world::tlb_protocol::{GenCells, Initiator, Responder, respond, shootdown};

const OLD: u64 = 0x1000;
const NEW: u64 = 0x2000;

/// Shared state of a 2-CPU machine: one PTE, the request generation and
/// acks, CPU1's cached translation (0 = none), and CPU1's pending IPI.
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
        self.0.ipi1.store(true, Ordering::Release);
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
        // Program order on CPU1: the flush completes before the ack store.
        self.0.tlb1.store(0, Ordering::Relaxed);
    }
    fn ack(&mut self, cpu: usize, generation: u64) {
        self.0.cells().ack(cpu, generation)
    }
}

/// A successful shootdown means CPU1 no longer caches the old translation:
/// the initiator may free the old frame. CPU1 walks the page table (fills
/// its TLB) both before and after answering the IPI.
#[test]
fn shootdown_ack_implies_no_stale_translation() {
    loom::model(|| {
        let m = Arc::new(Machine::new());
        let m1 = m.clone();
        let cpu1 = thread::spawn(move || {
            // Speculative/real page walk before the IPI.
            m1.tlb1
                .store(m1.pte.load(Ordering::SeqCst), Ordering::Relaxed);
            if m1.ipi1.load(Ordering::Acquire) {
                respond(&mut Resp(&m1), 1);
                // Refill after the flush.
                m1.tlb1
                    .store(m1.pte.load(Ordering::SeqCst), Ordering::Relaxed);
            }
        });
        // CPU0: change the PTE, then shoot down (bounded spins: may time out).
        m.pte.store(NEW, Ordering::SeqCst);
        let mut g = 0;
        let ok = shootdown(&mut g, &mut Init(&m), 0x4000, 2);
        if ok {
            assert_ne!(
                m.tlb1.load(Ordering::Relaxed),
                OLD,
                "acknowledged shootdown left a stale translation"
            );
        }
        cpu1.join().unwrap();
    });
}

#[test]
fn exhausted_generation_rejects_stale_ack_even_on_retry() {
    loom::model(|| {
        let m = Machine::new();
        let mut g = u64::MAX;
        m.cells().publish(g);
        m.cells().ack(1, g);
        m.tlb1.store(OLD, Ordering::Relaxed);
        m.pte.store(NEW, Ordering::Release);
        for _ in 0..2 {
            assert!(!shootdown(&mut g, &mut Init(&m), OLD, 1));
            assert_eq!(g, u64::MAX);
            assert_eq!(m.cells().read(), g);
            assert!(!m.ipi1.load(Ordering::Acquire));
            assert_eq!(m.tlb1.load(Ordering::Relaxed), OLD);
        }
    });
}

/// CPU1 finishes its first flush before the next PTE change, but can be
/// delayed between that flush and ACK. The old ACK cannot certify the new
/// mapping, even if it lands during the final scan of the second shootdown.
#[test]
fn late_ack_cannot_retire_a_new_mapping() {
    struct Delayed<'a>(&'a Machine);
    impl Responder for Delayed<'_> {
        fn read_gen(&mut self) -> u64 {
            self.0.cells().read()
        }
        fn flush_all(&mut self) {
            Resp(self.0).flush_all();
            // Signal flush completion, NOT acknowledgement, to CPU0.
            self.0.ipi1.store(false, Ordering::Release);
            thread::yield_now();
        }
        fn ack(&mut self, cpu: usize, generation: u64) {
            self.0.cells().ack(cpu, generation)
        }
    }
    loom::model(|| {
        let m = Arc::new(Machine::new());
        let mut g = 0;
        assert!(!shootdown(&mut g, &mut Init(&m), OLD, 0));
        let peer = m.clone();
        let cpu1 = thread::spawn(move || {
            respond(&mut Delayed(&peer), 1);
            peer.tlb1
                .store(peer.pte.load(Ordering::Acquire), Ordering::Relaxed);
        });
        while m.ipi1.load(Ordering::Acquire) {
            thread::yield_now();
        }
        m.pte.store(NEW, Ordering::Release);
        assert!(!shootdown(&mut g, &mut Init(&m), OLD, 1));
        cpu1.join().unwrap();
        assert_eq!(m.cells().acked(1), 1);
        assert_eq!(g, 2);
        respond(&mut Resp(&m), 1);
        assert_eq!(m.cells().acked(1), g);
        assert_eq!(m.tlb1.load(Ordering::Relaxed), 0);
    });
}
