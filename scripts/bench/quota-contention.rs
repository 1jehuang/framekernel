//! Offline Linux host microbenchmark. Build with `rustc --edition=2024 -O`.
//! Includes the actual ObjLedger, KObj drop, spinlock and production atomics.
//! Host has no kernel shootdown responder or optional HAL cost counters.
#![allow(dead_code, unused_imports)]
extern crate self as hal;
mod tlb {
    pub fn service_pending() {}
}
mod cost {
    pub enum Cost {
        LockAcquire,
        LockSpin,
    }
    pub fn add(_: Cost, _: u64) {}
}
#[path = "../../crates/hal/src/spinlock.rs"]
pub mod mm;
#[path = "../../crates/kernel/src/quota.rs"]
mod quota;
#[path = "../../crates/kernel/src/quota_step.rs"]
mod quota_step;
#[path = "../../crates/hal/src/sync.rs"]
mod sync;
use quota::ObjLedger;
use std::{hint::black_box, sync::Barrier, thread, time::Instant};

#[repr(align(128))]
struct Padded(ObjLedger);
const ITERS: u32 = 250_000;
const LEDGER: Padded = Padded(ObjLedger::new(4));
static LEDGERS: [Padded; 4] = [LEDGER; 4];

fn sample(workers: usize, shared: bool) -> f64 {
    let ready = Barrier::new(workers + 1);
    let gate = Barrier::new(workers + 1);
    thread::scope(|s| {
        let handles: Vec<_> = (0..workers)
            .map(|i| {
                let (ready, gate) = (&ready, &gate);
                s.spawn(move || {
                    let l = &LEDGERS[if shared { 0 } else { i }].0;
                    ready.wait();
                    gate.wait();
                    for _ in 0..ITERS {
                        drop(black_box(l.charge(1).unwrap()));
                    }
                    Instant::now()
                })
            })
            .collect();
        ready.wait();
        let start = Instant::now();
        gate.wait();
        let end = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .max()
            .unwrap();
        assert!(LEDGERS.iter().all(|l| l.0.used() == 0));
        (end - start).as_secs_f64() * 1e9 / (workers as f64 * f64::from(ITERS))
    })
}
fn main() {
    println!("threads,shared,repeat,wall_ns_per_pair");
    for workers in [1, 2, 4] {
        for repeat in 0..=7 {
            for shared in [repeat % 2 == 0, repeat % 2 != 0] {
                let ns = sample(workers, shared);
                if repeat != 0 {
                    println!("{workers},{shared},{repeat},{ns:.2}");
                }
            }
        }
    }
}
