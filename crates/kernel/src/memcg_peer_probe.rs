//! Local two-vCPU acceptance only: a kernel-side peer frame service on AP1.
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering::*};
use hal::{mm, percpu};

static VICTIM: AtomicU8 = AtomicU8::new(0);
static PEER: AtomicU8 = AtomicU8::new(0);
static READY: AtomicBool = AtomicBool::new(false);
static KILLS: AtomicU64 = AtomicU64::new(0);
static COMPLETED: AtomicU8 = AtomicU8::new(0);

fn service() {
    if percpu::cpu_id() != 1 || READY.load(Acquire) {
        return;
    }
    let victim = VICTIM.load(Acquire);
    let peer = PEER.load(Acquire);
    let previous = mm::current_domain();
    mm::set_current_domain(peer);
    crate::stats::set_cpu_weight(800);
    READY.store(true, Release);
    let start = hal::rng::rdtsc();
    let hz = hal::boottime::hz();
    let mut last = 0;
    for step in 1..=3 {
        // Distinct increasing watermarks in the 64 MiB victim. Sampling
        // again after each request rejects post-OOM/post-reap service.
        let used = loop {
            hal::tlb::service_pending();
            let used = mm::domain_stats(victim).0;
            if used >= step * 4096 && used > last {
                break used;
            }
            assert!(
                hal::rng::rdtsc().wrapping_sub(start) < 20 * hz,
                "peer pressure watermark timeout"
            );
            core::hint::spin_loop();
        };
        let t = hal::rng::rdtsc();
        assert_eq!(crate::stats::cpu_weight(), 800, "victim changed peer CPU weight");
        let frame = mm::alloc_frame_charged().expect("peer frame request");
        assert_eq!(mm::domain_stats(peer), (2, 4096));
        mm::write_frame(&frame, 0, &[step as u8]).expect("peer frame write");
        mm::dealloc_frame(frame);
        assert_eq!(mm::domain_stats(peer), (1, 4096));
        let cycles = hal::rng::rdtsc().wrapping_sub(t);
        assert!(cycles < hz, "peer request exceeded one second");
        last = mm::domain_stats(victim).0;
        assert!(last >= used);
        assert_eq!(
            crate::linux_abi::MEMCG_OOM_KILLS[victim as usize].load(Acquire),
            KILLS.load(Acquire)
        );
        hal::kprintln!(
            "[memcg-pressure] request={step} cpu=1 peer={peer} victim={victim} used={used} end={last} cycles={cycles} bound={hz}"
        );
    }
    mm::set_current_domain(previous);
    hal::kprintln!("[memcg-weight] peer retained 800 at all three pressure samples");
    COMPLETED.store(3, Release);
}

pub fn start(victim: u8, peer: u8, kills: u64) {
    assert_eq!(percpu::online(), 2);
    VICTIM.store(victim, Release);
    PEER.store(peer, Release);
    KILLS.store(kills, Release);
    percpu::set_ap_idle_hook(service);
    assert!(percpu::allow_ap_entry());
    let t = hal::rng::rdtsc();
    while !READY.load(Acquire) {
        hal::tlb::service_pending();
        assert!(hal::rng::rdtsc().wrapping_sub(t) < hal::boottime::hz() * 5);
    }
}

pub fn finish() {
    assert_eq!(COMPLETED.load(Acquire), 3);
}
