//! Loom: the production lock-free IPI token bucket (`hal/src/ipi_bucket.rs`)
//! under concurrent refills and takes never grants more tokens than the
//! starting tokens plus the whole periods elapsed by the latest clock read
//! (each period is minted once, by the CAS on `last`), and loses none.

use loom::sync::Arc;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::thread;
use modelcheck::loom_world::ipi_bucket::Bucket;

const PERIOD: u64 = 10;

fn run(start: u64, nows: [u64; 2], takes: usize) {
    loom::model(move || {
        let b = Arc::new(Bucket::unlimited());
        b.set(start, 100, PERIOD, 0);
        let granted = Arc::new(AtomicU64::new(0));
        let hs: Vec<_> = nows
            .iter()
            .map(|&now| {
                let (b, g) = (b.clone(), granted.clone());
                thread::spawn(move || {
                    b.refill_at(now);
                    for _ in 0..takes {
                        if b.try_take() {
                            g.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let minted = nows.iter().max().unwrap() / PERIOD;
        let g = granted.load(Ordering::Relaxed);
        assert!(g <= start + minted, "granted {g} > {start} + {minted}");
        // Conservation: nothing minted is lost.
        assert_eq!(g + b.tokens(), start + minted, "tokens lost or duplicated");
    });
}

#[test]
fn ipi_bucket_concurrent_refills_mint_each_period_once() {
    run(0, [10, 25], 2);
}

#[test]
fn ipi_bucket_concurrent_takes_never_overdraw() {
    run(1, [5, 5], 2);
}

#[test]
fn ipi_bucket_refill_races_take() {
    run(1, [0, 30], 3);
}
