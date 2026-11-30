//! O(1) Snapshot Freeze/Thaw & Fork Engine (`#![forbid(unsafe_code)]`).
//!
//! Captures tenant VFS state (via `CowVfs::snapshot()`), monotonic clock watermark,
//! and CSPRNG state. Guarantees clean clock resync on thaw and **mandatory CSPRNG
//! re-seeding on fork** before returning to userspace.

use crate::rng::SandboxRng;
use crate::sched::TenantId;
use crate::vfs::{CowVfs, VfsSnapshot};

/// Frozen O(1) snapshot of a tenant workspace.
#[derive(Clone)]
pub struct TenantSnapshot {
    pub tenant: TenantId,
    pub vfs_snap: VfsSnapshot,
    pub frozen_at_ns: u64,
    pub base_rng: SandboxRng,
}

/// Thawed tenant state ready to resume Ring 3 execution.
pub struct ThawedTenant {
    pub tenant: TenantId,
    pub vfs: CowVfs,
    pub rng: SandboxRng,
    /// Delta to subtract from host monotonic clock so guest time resumes without drift.
    pub clock_offset_ns: u64,
}

/// Freeze a tenant workspace in O(1).
pub fn freeze(
    tenant: TenantId,
    vfs: &mut CowVfs,
    rng: &SandboxRng,
    host_clock_ns: u64,
) -> TenantSnapshot {
    TenantSnapshot {
        tenant,
        vfs_snap: vfs.snapshot(),
        frozen_at_ns: host_clock_ns,
        base_rng: rng.clone(),
    }
}

/// Thaw or fork a frozen `TenantSnapshot` at `host_clock_ns`.
///
/// Always resyncs the monotonic clock offset and **mandatorily re-seeds the CSPRNG
/// on fork** so two clones from the same snapshot never produce identical random streams.
pub fn thaw(
    snap: &TenantSnapshot,
    new_tenant: TenantId,
    quota_bytes: usize,
    host_clock_ns: u64,
    is_fork: bool,
) -> ThawedTenant {
    let mut vfs = CowVfs::new(quota_bytes);
    vfs.rollback(&snap.vfs_snap);

    let mut rng = snap.base_rng.clone();
    if is_fork {
        rng.reseed_on_fork();
    }

    let clock_offset_ns = host_clock_ns.saturating_sub(snap.frozen_at_ns);
    ThawedTenant {
        tenant: new_tenant,
        vfs,
        rng,
        clock_offset_ns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freeze_and_fork_thaw_resyncs_clock_isolates_vfs_and_reseeds_rng() {
        let mut vfs = CowVfs::new(4096);
        vfs.write_file("/workspace", "state.txt", b"v1").unwrap();
        let rng = SandboxRng::from_hardware();

        let snap = freeze(TenantId(1), &mut vfs, &rng, 1_000_000);

        // Two independent forks thawed 5 seconds later.
        let mut t1 = thaw(&snap, TenantId(2), 4096, 6_000_000_000, true);
        let mut t2 = thaw(&snap, TenantId(3), 4096, 6_000_000_000, true);

        assert_eq!(t1.clock_offset_ns, 5_999_000_000);
        assert_eq!(
            &*t1.vfs.read_file("/workspace", "state.txt").unwrap(),
            b"v1"
        );

        // Mutating t1 must not affect t2.
        t1.vfs
            .write_file("/workspace", "state.txt", b"v2-t1")
            .unwrap();
        assert_eq!(
            &*t2.vfs.read_file("/workspace", "state.txt").unwrap(),
            b"v1"
        );

        // Mandatory CSPRNG divergence across forks.
        assert_ne!(t1.rng.next_u64(), t2.rng.next_u64());
    }
}
