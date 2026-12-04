//! Shuttle: CoW break after a timed-out shootdown (scorpion finding b,
//! docs/tla cfg tlb_timeout). A fork downgrade's shootdown was never
//! acknowledged by CPU 2, which kept a *writable* TLB entry to the frame
//! `old`. CPU 1 then takes a CoW write fault on the same page and breaks it
//! (copy `old` -> `new`, install `new`). CPU 2 stores through whatever
//! translation it holds. A store must never be lost: the final mapped frame
//! holds it.
//!
//! Production rule (`paging::cow` + `tlb::stale_possible`): with the
//! timeout taint set, the break first completes an acknowledged full flush,
//! and if that is not acknowledged it changes nothing (the fault retries).

use shuttle::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use shuttle::sync::{Arc, Mutex};
use shuttle::thread;

const OLD: u8 = 1;
const NEW: u8 = 2;

struct World {
    /// Frame contents.
    old: AtomicU32,
    new: AtomicU32,
    /// The PTE (which frame the page maps).
    pte: AtomicU8,
    /// CPU 2's TLB: Some(frame) while it caches a writable translation.
    cpu2_tlb: AtomicU8,
    /// CPU 2 answers shootdown IPIs (false = stuck, every round times out).
    cpu2_acks: AtomicBool,
    /// `tlb::TIMEOUT_TAINT`.
    taint: AtomicBool,
    /// An IPI is taken only between instructions: CPU 2's translate+store
    /// is one instruction, and an acknowledgement cannot split it.
    cpu2_insn: Mutex<()>,
}

impl World {
    fn frame(&self, f: u8) -> &AtomicU32 {
        if f == OLD { &self.old } else { &self.new }
    }
    /// CPU 2 stores 7: through its TLB entry if any, else a fresh walk.
    fn cpu2_store(&self) {
        let mut g = self.cpu2_insn.lock().unwrap();
        let mut f = self.cpu2_tlb.load(Ordering::SeqCst);
        if f == 0 {
            // A fresh walk of the CoW leaf is read-only: the store faults
            // and retries until the break installed the writable `new`.
            while self.pte.load(Ordering::SeqCst) != NEW {
                drop(g);
                thread::yield_now();
                g = self.cpu2_insn.lock().unwrap();
            }
            f = NEW;
            self.cpu2_tlb.store(f, Ordering::SeqCst);
        }
        self.frame(f).store(7, Ordering::SeqCst);
        drop(g);
    }
    /// Acknowledged full flush: CPU 2 drops its entry iff it answers.
    fn flush_all(&self) -> bool {
        if self.cpu2_acks.load(Ordering::SeqCst) {
            let _ack = self.cpu2_insn.lock().unwrap();
            self.cpu2_tlb.store(0, Ordering::SeqCst);
            self.taint.store(false, Ordering::SeqCst);
            true
        } else {
            false
        }
    }
    /// CPU 1's CoW break; `guard` = the production taint check.
    fn cow_break(&self, guard: bool) {
        if guard && self.taint.load(Ordering::SeqCst) && !self.flush_all() {
            return; // CowFault::Resolved: nothing changed, the fault retries
        }
        let v = self.old.load(Ordering::SeqCst);
        self.new.store(v, Ordering::SeqCst);
        self.pte.store(NEW, Ordering::SeqCst);
        // cow_break_commit: shootdown of va (may time out: leak `old`).
        self.flush_all();
    }
}

/// PCT (depth 3) plus random schedules (the fault-retry loop makes DFS
/// unbounded); `MODELCHECK_ITERS` each, default 2000.
fn check(f: impl Fn() + Send + Sync + 'static) {
    let n: usize = std::env::var("MODELCHECK_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    let f = std::sync::Arc::new(f);
    let g = f.clone();
    let _serial = modelcheck::shuttle_serial();
    shuttle::check_pct(move || g(), n, 3);
    shuttle::check_random(move || f(), n);
}

fn run(guard: bool, acks: bool) {
    let w = Arc::new(World {
        old: AtomicU32::new(0),
        new: AtomicU32::new(0),
        pte: AtomicU8::new(OLD),
        cpu2_tlb: AtomicU8::new(OLD), // stale writable from the timed-out downgrade
        cpu2_acks: AtomicBool::new(acks),
        taint: AtomicBool::new(true),
        cpu2_insn: Mutex::new(()),
    });
    let w2 = w.clone();
    let cpu2 = thread::spawn(move || w2.cpu2_store());
    w.cow_break(guard);
    cpu2.join().unwrap();
    let f = w.pte.load(Ordering::SeqCst);
    assert_eq!(
        w.frame(f).load(Ordering::SeqCst),
        7,
        "lost write: CPU 2 stored through a stale writable entry to the pre-break frame"
    );
}

#[test]
fn cow_break_after_timeout_never_loses_writes() {
    for acks in [true, false] {
        check(move || run(true, acks));
    }
}

/// Mutation: without the taint check the break copies while CPU 2 still
/// writes through its stale entry (the tlb_timeout TLA+ violation).
#[test]
#[should_panic(expected = "lost write")]
fn cow_break_without_taint_check_loses_writes() {
    check(|| run(false, false));
}
