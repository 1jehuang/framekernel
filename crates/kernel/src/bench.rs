//! Hardware `RDTSC` cycle-counter microbenchmark suite (`#![forbid(unsafe_code)]`).
//!
//! Measures real CPU cycles per operation for `rust-kernel`'s core hot paths:
//! - O(1) CoW VFS `snapshot()` / `fork()` / `rollback()`
//! - Host-wide `SharedCasCache::intern()` deduplication hit
//! - `ProcessTable::fork_process()` (O(1) VFS fork + mandatory CSPRNG re-seed)

use crate::cas::SharedCasCache;
use crate::proc::ProcessTable;
use crate::rng::SandboxRng;
use crate::sched::TenantId;
use crate::vfs::CowVfs;

#[derive(Clone, Copy, Debug)]
pub struct BenchReport {
    pub vfs_snapshot_cycles: u64,
    pub vfs_fork_cycles: u64,
    pub cas_hit_cycles: u64,
    pub proc_fork_cycles: u64,
}

#[inline]
fn read_cycles() -> u64 {
    hal::rng::rdtsc()
}

/// Run the core kernel microbenchmarks and return average cycles per operation.
pub fn run_all(iters: u64) -> BenchReport {
    let iters = iters.max(1);

    // 1. O(1) CoW VFS snapshot + rollback
    let mut vfs = CowVfs::new(1024 * 1024);
    let _ = vfs.write_file("/workspace", "Cargo.toml", b"[package]\nname=\"demo\"\n");
    let t0 = read_cycles();
    for _ in 0..iters {
        let s = vfs.snapshot();
        vfs.rollback(&s);
    }
    let vfs_snapshot_cycles = read_cycles().saturating_sub(t0) / iters;

    // 2. O(1) CoW VFS fork
    let t0 = read_cycles();
    for _ in 0..iters {
        let _child = vfs.fork();
    }
    let vfs_fork_cycles = read_cycles().saturating_sub(t0) / iters;

    // 3. SharedCasCache zero-copy dedup hit
    let mut cas = SharedCasCache::new(1024 * 1024);
    let blob = [0xABu8; 4096];
    let _ = cas.intern(&blob, crate::cas::Label::Public);
    let t0 = read_cycles();
    for _ in 0..iters {
        let _ = cas.intern(&blob, crate::cas::Label::Public);
    }
    let cas_hit_cycles = read_cycles().saturating_sub(t0) / iters;

    // 4. ProcessTable::fork_process (CoW VFS fork + mandatory CSPRNG re-seed)
    let mut table = ProcessTable::new((iters as usize) + 8);
    let root = table
        .spawn_root(TenantId(1), vfs, SandboxRng::from_hardware())
        .unwrap();
    let t0 = read_cycles();
    for _ in 0..iters {
        let child = table.fork_process(root).unwrap();
        let _ = table.exit_process(child, 0);
        let _ = table.wait4(root, child as i64);
    }
    let proc_fork_cycles = read_cycles().saturating_sub(t0) / iters;

    BenchReport {
        vfs_snapshot_cycles,
        vfs_fork_cycles,
        cas_hit_cycles,
        proc_fork_cycles,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn microbenchmarks_run_cleanly() {
        let r = run_all(64);
        assert!(r.vfs_snapshot_cycles < 1_000_000);
        assert!(r.cas_hit_cycles < 1_000_000);
    }
}
