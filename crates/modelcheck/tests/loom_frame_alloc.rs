//! Loom: concurrent alloc/free on the production frame allocator
//! (`hal::mm::FrameAllocator`, the exact type behind `FRAME_ALLOC`) under the
//! production `SpinLock` (crates/hal/src/spinlock.rs, Loom atomics).
//!
//! Every frame's memory is a Loom-tracked cell. Each thread runs the
//! production protocol of `mm::alloc_frame`/`mm::dealloc_frame`: issue under
//! the lock, scrub and use the frame with the lock dropped (as
//! `scrub_before_exposure` does), then free under the lock. Loom explores
//! every interleaving; a frame issued to two threads at once (FA-1 broken),
//! or exposed to a new owner before the old owner's last write is ordered
//! by the lock (a missing happens-before), is a Loom data-race failure. The
//! new owner must see zero after its scrub (FA-2), and every frame is free
//! again at the end (no leak).

use loom::cell::UnsafeCell;
use loom::sync::Arc;
use loom::thread;
use modelcheck::loom_world::spinlock::SpinLock;

use hal::boot::BootInfo;
use hal::mm::FrameAllocator;

const PAGE: u64 = 4096;
const BASE: u64 = 0x20_0000;
const FRAMES: usize = 2;

struct World {
    alloc: SpinLock<FrameAllocator>,
    mem: Vec<UnsafeCell<u64>>,
}

// SAFETY: frame cells are only touched by the frame's current owner; any
// overlap is exactly what Loom's tracked cells report as a race.
unsafe impl Sync for World {}
unsafe impl Send for World {}

fn world(charge_limit: Option<u64>) -> Arc<World> {
    let mut info = BootInfo::empty();
    info.push_usable_region(BASE, FRAMES as u64 * PAGE);
    let mut a = FrameAllocator::empty();
    a.init_from_boot_info(&info);
    let (base, end) = a.span();
    let words = ((end - base) / PAGE).div_ceil(64) as usize;
    assert!(a.enable_bitmap(Box::leak(vec![0u64; words].into_boxed_slice())));
    if let Some(l) = charge_limit {
        assert!(a.enable_charge(Box::leak(vec![0u64; words].into_boxed_slice())));
        a.set_charge_limit(l);
    }
    Arc::new(World {
        alloc: SpinLock::new(a),
        mem: (0..FRAMES).map(|_| UnsafeCell::new(0xdead)).collect(),
    })
}

fn slot(addr: u64) -> usize {
    let i = ((addr - BASE) / PAGE) as usize;
    assert!(i < FRAMES, "issued a frame outside the region");
    i
}

/// One owner lifetime: issue, scrub + use unlocked, free.
fn cycle(w: &World, tag: u64, charged: bool) {
    let f = if charged {
        let mut g = w.alloc.lock();
        let r = g.alloc_charged();
        let (used, max) = g.charge_stats();
        assert!(used <= max, "K-e: usage above memory.max");
        drop(g);
        match r {
            Ok(f) => f,
            Err(_) => return,
        }
    } else {
        match w.alloc.lock().alloc_frame() {
            Some(f) => f,
            None => return,
        }
    };
    let i = slot(f.addr());
    // scrub_before_exposure: after the lock is dropped.
    w.mem[i].with_mut(|p| unsafe { *p = 0 });
    assert_eq!(
        w.mem[i].with(|p| unsafe { *p }),
        0,
        "FA-2: exposed unzeroed"
    );
    w.mem[i].with_mut(|p| unsafe { *p = tag });
    assert_eq!(w.mem[i].with(|p| unsafe { *p }), tag, "FA-1: frame shared");
    w.alloc.lock().dealloc_frame(f);
}

/// `FrameAllocator` is large (fixed DMA-pin and recycle arrays): give every
/// model thread a big stack.
const STACK: usize = 32 << 20;

fn spawn<F: FnOnce() + Send + 'static>(f: F) -> thread::JoinHandle<()> {
    thread::Builder::new().stack_size(STACK).spawn(f).unwrap()
}

fn run(threads: u64, rounds: u64, charge: Option<u64>) {
    run_bounded(threads, rounds, charge, 3)
}

fn run_bounded(threads: u64, rounds: u64, charge: Option<u64>, bound: usize) {
    // Preemption bound 3 (Loom's recommended bound; CHESS: almost all
    // concurrency bugs need at most 2-3 preemptions).
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(bound);
    b.max_branches = 100_000;
    b.check(move || spawn(move || body(threads, rounds, charge)).join().unwrap());
}

fn body(threads: u64, rounds: u64, charge: Option<u64>) {
    {
        let w = world(charge);
        let hs: Vec<_> = (0..threads)
            .map(|t| {
                let w = w.clone();
                spawn(move || {
                    for r in 0..rounds {
                        cycle(&w, 1 + t * 16 + r, charge.is_some());
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let mut a = w.alloc.lock();
        if charge.is_some() {
            assert_eq!(a.charge_stats().0, 0, "charge leaked");
        }
        // Every frame is free again: exactly FRAMES can be issued, distinct.
        let x = a.alloc_frame().expect("frame leaked");
        let y = a.alloc_frame().expect("frame leaked");
        assert_ne!(x.addr(), y.addr());
        assert!(a.alloc_frame().is_none());
    }
}

/// Two CPUs, each two full owner lifetimes (forces reuse across CPUs).
#[test]
fn frame_alloc_concurrent_alloc_free_unique_and_zeroed() {
    run(2, 2, None);
}

/// Three CPUs contending for two frames (one must see exhaustion);
/// preemption bound 1 keeps the three-thread space tractable.
#[test]
fn frame_alloc_three_cpus_two_frames() {
    run_bounded(3, 1, None, 1);
}

/// Charged path under contention: usage never exceeds memory.max = 1 and
/// returns to zero.
#[test]
fn frame_alloc_charged_concurrent_bounded() {
    run(2, 2, Some(1));
}
