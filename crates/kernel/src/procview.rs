//! What a tenant reads from host-wide procfs files (`/proc/meminfo`,
//! `/proc/stat`, `/proc/loadavg`, `/proc/uptime`, `sysinfo(2)`): numbers
//! computed only from the tenant's own state and a fixed fake host.
//! Arithmetic Verus-verified in place in `procview_step` (crate root
//! `crates/kernel/verus/procview_step.rs`).
//!
//! Inputs, all tenant-owned or fixed per boot:
//! - memory: the tenant's charge domain `(memory.current, memory.max)` and
//!   the host's frame count at boot (`hal::mm::domain_stats` and `total_frames`);
//! - CPU: the session's own `cpu.stat` user/system microseconds;
//! - tasks: the tenant's own `cgroup.procs` (Verus `cgroup_members`);
//! - time: the tenant's own (snapshot-resynced) monotonic clock.
//!
//! FIXED: `MemFree`/`MemAvailable` (and `sysinfo.freeram`) were capped by
//! the host's free frames, so a tenant read other tenants' memory usage
//! from `/proc/meminfo` (a cross-tenant channel and a covert channel).
//!
//! Verus proves the exact views for all inputs: `mem_view` (total =
//! min(host frames, memory.max), free = total - own usage, free <= total),
//! `stat_ticks` (USER_HZ ticks of own time). Noninterference holds by
//! construction (every input is a parameter, the renderers take only the
//! view); host fuzz `procfs_view_ignores_other_tenants` checks the whole
//! path from a real `hal::mm::FrameAllocator` and `cgroup_members::collect`.

extern crate alloc;
use crate::procview_step::{mem_view, stat_ticks};
use alloc::string::String;

/// The reader is running (`procs_running`).
const RUNNING: u64 = 1;

/// Everything a tenant's host-wide proc files show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantView {
    /// `(memory.current, memory.max)` of the tenant's charge domain, frames.
    pub mem: (u64, u64),
    /// Host frames at boot (fixed per host).
    pub host_frames: u64,
    /// Online CPUs (fixed per host).
    pub cpus: u64,
    /// Own `cpu.stat` user and system microseconds.
    pub cpu_us: (u64, u64),
    /// Own processes (`cgroup.procs`, the reader's pid namespace).
    pub procs: alloc::vec::Vec<i64>,
    /// Own monotonic clock, nanoseconds.
    pub uptime_ns: u64,
}

impl TenantView {
    /// `(MemTotal, MemFree)` in bytes.
    pub fn mem_bytes(&self) -> (u64, u64) {
        let (t, f) = mem_view(self.mem.0, self.mem.1, self.host_frames);
        let pg = hal::PAGE_SIZE as u64;
        (t.saturating_mul(pg), f.saturating_mul(pg))
    }

    pub fn meminfo(&self) -> String {
        let (total, free) = self.mem_bytes();
        render_meminfo(total, free)
    }

    /// `/proc/stat`: own CPU time on one aggregate line and per CPU 0; no
    /// host-wide idle, interrupt or boot-time counters (fixed 0).
    pub fn stat(&self) -> String {
        let (u, s) = (stat_ticks(self.cpu_us.0), stat_ticks(self.cpu_us.1));
        let n = self.procs.len() as u64;
        let run = RUNNING;
        let mut t = alloc::format!("cpu  {u} 0 {s} 0 0 0 0 0 0 0\n");
        for i in 0..self.cpus.max(1) {
            // The tenant's time is booked on cpu0; the others show none.
            let (cu, cs) = if i == 0 { (u, s) } else { (0, 0) };
            t.push_str(&alloc::format!("cpu{i} {cu} 0 {cs} 0 0 0 0 0 0 0\n"));
        }
        t.push_str(&alloc::format!(
            "intr 0\nctxt 0\nbtime 0\nprocesses {n}\nprocs_running {run}\nprocs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n"
        ));
        t
    }

    /// `/proc/loadavg`: no host load average; own running/total tasks and
    /// own highest pid.
    pub fn loadavg(&self) -> String {
        let n = self.procs.len() as u64;
        let last = self.procs.iter().copied().max().unwrap_or(1);
        alloc::format!("0.00 0.00 0.00 {}/{n} {last}\n", RUNNING)
    }

    /// `/proc/uptime`: own clock; idle time 0 (no host idle).
    pub fn uptime(&self) -> String {
        let cs = self.uptime_ns / 10_000_000;
        alloc::format!("{}.{:02} 0.00\n", cs / 100, cs % 100)
    }
}

/// `/proc/meminfo` with the keys allocators and build tools parse.
pub fn render_meminfo(total: u64, free: u64) -> String {
    let (t, f) = (total / 1024, free / 1024);
    alloc::format!(
        "MemTotal:       {t:8} kB\nMemFree:        {f:8} kB\nMemAvailable:   {f:8} kB\n\
         Buffers:               0 kB\nCached:                0 kB\nSwapCached:            0 kB\n\
         SwapTotal:             0 kB\nSwapFree:              0 kB\nShmem:                 0 kB\n\
         HugePages_Total:       0\nHugePages_Free:        0\nHugepagesize:       2048 kB\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup_members::{Rec, collect};
    use alloc::boxed::Box;
    use alloc::vec;
    use alloc::vec::Vec;
    use hal::mm::FrameAllocator;
    use hal::{BootInfo, PAGE_SIZE};

    fn allocator() -> FrameAllocator {
        let mut info = BootInfo::empty();
        info.push_usable_region(0x20_0000, 512 * PAGE_SIZE as u64);
        let mut a = FrameAllocator::empty();
        a.init_from_boot_info(&info);
        let (base, end) = a.span();
        let words = ((end - base) / PAGE_SIZE as u64).div_ceil(64) as usize;
        assert!(a.enable_bitmap(Box::leak(vec![0u64; words].into_boxed_slice())));
        assert!(a.enable_charge(Box::leak(vec![0u64; words].into_boxed_slice())));
        assert!(a.enable_charge_domains(Box::leak(vec![0u8; words * 64].into_boxed_slice())));
        a
    }

    fn view(a: &FrameAllocator, recs: &[Rec], ns: u64, me: i64, cpu: (u64, u64)) -> TenantView {
        let (cur, limit) = a.domain_stats(1);
        let host = a.total_frames();
        TenantView {
            mem: (cur, limit),
            host_frames: host,
            cpus: 4,
            cpu_us: cpu,
            procs: collect(ns, me, recs).0,
            uptime_ns: 7_123_456_789,
        }
    }

    fn files(v: &TenantView) -> [String; 4] {
        [v.meminfo(), v.stat(), v.loadavg(), v.uptime()]
    }

    /// Two hosts run the same tenant-1 history; on one, tenant 2 (another
    /// charge domain and pid namespace) and uncharged kernel allocations
    /// also run. Every host-wide proc file tenant 1 reads is identical.
    /// The pre-fix meminfo (free capped by host free frames) differs.
    #[test]
    fn procfs_view_ignores_other_tenants() {
        let mut old_leaked = false;
        for seed in 1..=40u64 {
            let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            let mut rnd = |n: u64| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x % n
            };
            let (mut busy, mut quiet) = (allocator(), allocator());
            // Bounded so tenant 1 never hits host exhaustion (that is the
            // allocator's isolation, proved in hal, not this view's).
            busy.set_domain_limit(2, 150);
            let (mut mine_b, mut mine_q, mut other) = (Vec::new(), Vec::new(), Vec::new());
            let mut recs_b: Vec<Rec> = Vec::new();
            let mut recs_q: Vec<Rec> = Vec::new();
            let mut pid = 100i64;
            for _ in 0..300 {
                match rnd(6) {
                    0 => {
                        if let (Ok(f), Ok(g)) =
                            (busy.alloc_charged_to(1), quiet.alloc_charged_to(1))
                        {
                            mine_b.push(f);
                            mine_q.push(g);
                        }
                    }
                    1 if !mine_b.is_empty() => {
                        busy.dealloc_frame(mine_b.pop().unwrap());
                        quiet.dealloc_frame(mine_q.pop().unwrap());
                    }
                    2 => {
                        if let Ok(f) = busy.alloc_charged_to(2) {
                            other.push(f);
                        }
                        if other.len() < 250
                            && let Some(f) = busy.alloc_frame()
                        {
                            other.push(f);
                        }
                    }
                    3 if !other.is_empty() => busy.dealloc_frame(other.pop().unwrap()),
                    4 => {
                        // Tenant 2 spawns (its own pid namespace).
                        pid += 1;
                        recs_b.push(Rec {
                            ns: 2,
                            pid,
                            vpid: pid - 99,
                            tid: pid,
                            zombie: false,
                        });
                    }
                    _ => {
                        pid += 1;
                        let r = Rec {
                            ns: 1,
                            pid,
                            vpid: pid - 99,
                            tid: pid,
                            zombie: false,
                        };
                        recs_b.push(r);
                        recs_q.push(r);
                    }
                }
                let cpu = (rnd(1 << 30), rnd(1 << 20));
                let me = recs_q.first().map_or(0, |r| r.pid);
                let vb = view(&busy, &recs_b, 1, me, cpu);
                let vq = view(&quiet, &recs_q, 1, me, cpu);
                assert_eq!(
                    files(&vb),
                    files(&vq),
                    "seed {seed}: tenant 2 visible to tenant 1"
                );
                // Regression oracle: the old formula leaked host usage.
                let old = |a: &FrameAllocator| {
                    let (t, _) = vb.mem_bytes();
                    let pg = PAGE_SIZE as u64;
                    (t / pg)
                        .saturating_sub(vb.mem.0)
                        .min(a.total_frames() - a.allocated_frames())
                };
                old_leaked |= old(&busy) != old(&quiet);
            }
        }
        assert!(old_leaked, "the fuzz must reach the pre-fix leak");
    }

    #[test]
    fn view_files_layout() {
        let v = TenantView {
            mem: (10, 100),
            host_frames: 1000,
            cpus: 2,
            cpu_us: (2_500_000, 1_000_000),
            procs: vec![1, 7],
            uptime_ns: 3_250_000_000,
        };
        assert!(
            v.meminfo()
                .starts_with("MemTotal:            400 kB\nMemFree:             360 kB\n")
        );
        assert!(
            v.stat()
                .starts_with("cpu  250 0 100 0 0 0 0 0 0 0\ncpu0 250 0 100")
        );
        assert!(v.stat().contains("cpu1 0 0 0 "));
        assert!(v.stat().contains("processes 2\nprocs_running 1\n"));
        assert_eq!(v.loadavg(), "0.00 0.00 0.00 1/2 7\n");
        assert_eq!(v.uptime(), "3.25 0.00\n");
    }
}
