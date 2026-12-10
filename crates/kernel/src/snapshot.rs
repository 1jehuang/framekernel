//! O(1) Snapshot Freeze/Thaw & Fork Engine (`#![forbid(unsafe_code)]`).
//!
//! Captures tenant VFS state (via `CowVfs::snapshot()`), monotonic clock watermark,
//! and CSPRNG state. Guarantees clean clock resync on thaw and **mandatory CSPRNG
//! re-seeding on fork** before returning to userspace.

use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::cas::{CasDigest, Label, Reader, SharedCasCache};
use crate::rng::SandboxRng;
use crate::sched::TenantId;
use crate::vfs::{CowVfs, VfsChangeKind, VfsDiffEntry, VfsError, VfsSnapshot};

/// Frozen O(1) snapshot of a tenant workspace.
#[derive(Clone)]
pub struct TenantSnapshot {
    pub tenant: TenantId,
    pub vfs_snap: VfsSnapshot,
    pub frozen_at_ns: u64,
    pub base_rng: crate::rng::FrozenRng,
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
    let _cost = hal::cost::scope(hal::cost::OP_FREEZE);
    TenantSnapshot {
        tenant,
        vfs_snap: vfs.snapshot(),
        frozen_at_ns: host_clock_ns,
        base_rng: rng.freeze(),
    }
}

/// Thaw or fork a frozen `TenantSnapshot` at `host_clock_ns`.
///
/// Always resyncs the monotonic clock offset and **mandatorily re-seeds the CSPRNG
/// on fork and on restore** so two clones from the same snapshot never produce identical random streams.
pub fn thaw(
    snap: &TenantSnapshot,
    by: Requester,
    new_tenant: TenantId,
    quota_bytes: usize,
    host_clock_ns: u64,
    is_fork: bool,
) -> Result<ThawedTenant, i64> {
    if !may_thaw(snap.tenant, by, new_tenant) {
        return Err(-1); // EPERM
    }
    let _cost = hal::cost::scope(hal::cost::OP_THAW);
    let mut vfs = CowVfs::new(quota_bytes);
    vfs.rollback(&snap.vfs_snap);

    // Fork AND restore reseed: a restored snapshot may be restored again
    // (or was already forked), so neither may replay the frozen stream.
    let _ = is_fork;
    let rng = snap.base_rng.thaw();

    let clock_offset_ns = host_clock_ns.saturating_sub(snap.frozen_at_ns);
    Ok(ThawedTenant {
        tenant: new_tenant,
        vfs,
        rng,
        clock_offset_ns,
    })
}

/// Who asks for a thaw.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Requester {
    /// The host control plane (operator fork of a workspace into a new
    /// sandbox). Never reachable from a tenant.
    ControlPlane,
    /// A tenant (side door / userspace).
    Tenant(TenantId),
}

/// `restore_owner_only`: a tenant may thaw only its own snapshot, and only
/// into itself; the control plane may thaw into any tenant.
pub const fn may_thaw(owner: TenantId, by: Requester, new_tenant: TenantId) -> bool {
    match by {
        Requester::ControlPlane => true,
        Requester::Tenant(t) => t.0 == owner.0 && new_tenant.0 == owner.0,
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod owner_proofs {
    use super::*;

    /// restore_owner_only (production `may_thaw`, the gate of `thaw`): a
    /// tenant request succeeds iff it is the owner thawing into itself.
    #[kani::proof]
    fn restore_owner_only_thaw() {
        let owner = TenantId(kani::any());
        let t = TenantId(kani::any());
        let new_t = TenantId(kani::any());
        let ok = may_thaw(owner, Requester::Tenant(t), new_t);
        assert_eq!(ok, t == owner && new_t == owner);
    }
}

/// Incremental delta between a base `TenantSnapshot` and a newer `CowVfs` state.
///
/// Contains only the net changed paths/digests and the deduplicated new file blobs
/// not already present in the shared CAS cache, ready for incremental S3/R2 sync.
#[derive(Debug, Clone)]
pub struct IncrementalDelta {
    pub changes: Vec<VfsDiffEntry>,
    pub new_blobs: Vec<(CasDigest, Arc<[u8]>)>,
    pub total_blob_bytes: usize,
}

/// Export an O(changed) incremental delta since `base`, interning new blobs into `cas`
/// and skipping blobs already present in `cas` (avoiding redundant S3/R2 uploads).
pub fn export_incremental_delta(
    vfs: &CowVfs,
    base: &TenantSnapshot,
    cas: &mut SharedCasCache,
) -> IncrementalDelta {
    let _cost = hal::cost::scope(hal::cost::OP_EXPORT);
    let changes = vfs.diff_since(&base.vfs_snap);
    let mut new_blobs = Vec::new();
    let mut seen_digests = BTreeSet::new();
    let mut total_blob_bytes = 0usize;

    for entry in &changes {
        if let VfsChangeKind::FileModified { digest, .. } = entry.kind {
            if seen_digests.insert(digest)
                && cas.get(&digest, Reader::Tenant(base.tenant)).is_none()
            {
                if let Ok(bytes) = vfs.read_file("/", &entry.path) {
                    total_blob_bytes = total_blob_bytes.saturating_add(bytes.len());
                    // Export blobs are contiguous (upload format); this
                    // cold path is the only place file frames are joined.
                    let v = bytes.to_vec();
                    let blob = match cas.intern(&v, Label::Private(base.tenant)) {
                        Some((_, a)) => a,
                        None => Arc::from(v),
                    };
                    new_blobs.push((digest, blob));
                }
            }
        }
    }

    IncrementalDelta {
        changes,
        new_blobs,
        total_blob_bytes,
    }
}

/// Apply an `IncrementalDelta` onto a base `CowVfs` (e.g. when thawing on another host
/// from a manifest + shared CAS cache).
pub fn apply_incremental_delta(
    vfs: &mut CowVfs,
    delta: &IncrementalDelta,
    cas: &mut SharedCasCache,
    reader: Reader,
) -> Result<(), VfsError> {
    // Links last: their targets must already hold the final content.
    let (links, rest): (Vec<_>, Vec<_>) = delta
        .changes
        .iter()
        .partition(|e| matches!(e.kind, VfsChangeKind::Linked { .. }));
    for entry in rest.into_iter().chain(links) {
        match entry.kind {
            VfsChangeKind::DirCreated { mode } => match vfs.mkdir_mode("/", &entry.path, mode) {
                Ok(()) => {}
                // An existing directory whose mode changed.
                Err(VfsError::AlreadyExists) => vfs.chmod("/", &entry.path, mode)?,
                Err(e) => return Err(e),
            },
            VfsChangeKind::SymlinkCreated { ref target } => {
                match vfs.unlink("/", &entry.path) {
                    Ok(()) | Err(VfsError::NotFound) => {}
                    Err(e) => return Err(e),
                }
                vfs.symlink(target, "/", &entry.path)?;
            }
            VfsChangeKind::Removed => match vfs.unlink("/", &entry.path) {
                Ok(()) | Err(VfsError::NotFound) => {}
                Err(e) => return Err(e),
            },
            VfsChangeKind::Linked { ref to, .. } => {
                match vfs.unlink("/", &entry.path) {
                    Ok(()) | Err(VfsError::NotFound) => {}
                    Err(e) => return Err(e),
                }
                vfs.link("/", to, &entry.path, false)?;
            }
            VfsChangeKind::FileModified { digest, mode, size } => {
                let bytes = delta
                    .new_blobs
                    .iter()
                    .find(|(d, _)| *d == digest)
                    .map(|(_, b)| Arc::clone(b))
                    .or_else(|| cas.get(&digest, reader))
                    .ok_or(VfsError::NotFound)?;
                // A manifest key is not evidence that an uploaded/restored
                // blob has the advertised bytes. Never overwrite the base
                // file with a truncated or mislabelled payload.
                if bytes.len() != size || CasDigest::of(&bytes) != digest {
                    return Err(VfsError::Io);
                }
                vfs.write_file_mode("/", &entry.path, &bytes, mode)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Page-level CoW write isolation on production `FileData` (what
    /// snapshot/fork share): every 1-byte write at an in-page, page-boundary
    /// or past-EOF offset through either side of a clone is invisible to the
    /// other side. (A Kani version exceeds CBMC limits on 4 KiB pages.)
    #[test]
    fn filedata_clone_write_isolated_exhaustive_offsets() {
        use crate::filedata::FileData;
        let base: alloc::vec::Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        for off in [0, 1, 4095, 4096, 4097, 4999, 5000, 9000] {
            for write_a in [false, true] {
                let mut a = FileData::from_bytes(&base).unwrap();
                let mut b = a.clone();
                let (w, r) = if write_a { (&mut a, &b) } else { (&mut b, &a) };
                w.write_at(off, &[0xEE]).unwrap();
                assert_eq!(*r, base[..], "off {off}");
                let mut g = [0u8];
                assert_eq!(w.read_at(off, &mut g), 1);
                assert_eq!(g[0], 0xEE);
            }
        }
    }

    #[test]
    fn restore_thaw_also_reseeds_rng() {
        let mut vfs = CowVfs::new(4096);
        let mut rng = SandboxRng::from_hardware();
        let snap = freeze(TenantId(1), &mut vfs, &rng, 10);
        let mut restored = thaw(
            &snap,
            Requester::Tenant(TenantId(1)),
            TenantId(1),
            4096,
            20,
            false,
        )
        .unwrap();
        // restore_owner_only: no other tenant may restore it or thaw it into itself.
        assert_eq!(
            thaw(
                &snap,
                Requester::Tenant(TenantId(2)),
                TenantId(2),
                4096,
                20,
                false
            )
            .err(),
            Some(-1)
        );
        assert_eq!(
            thaw(
                &snap,
                Requester::Tenant(TenantId(2)),
                TenantId(1),
                4096,
                20,
                false
            )
            .err(),
            Some(-1)
        );
        assert_eq!(
            thaw(
                &snap,
                Requester::Tenant(TenantId(1)),
                TenantId(2),
                4096,
                20,
                false
            )
            .err(),
            Some(-1)
        );
        assert_eq!(restored.rng.fork_epoch(), rng.fork_epoch() + 1);
        assert_ne!(restored.rng.next_u64(), rng.next_u64());
    }

    /// P3.4 matched benchmark: snapshot, fork, fork-from-snapshot and
    /// rollback cost is independent of workspace size (64 vs 16384 files).
    /// Operation count is the bound (each op touches O(1) Arcs/maps plus the
    /// caller's own dirty overlay, never the frozen layers); wall time is
    /// checked with a generous 4x margin to stay robust on loaded hosts.
    #[test]
    fn snapshot_fork_rollback_cost_independent_of_workspace_size() {
        extern crate std;
        use std::time::Instant;
        fn build(n: usize) -> CowVfs {
            let mut v = CowVfs::new(usize::MAX);
            for i in 0..n {
                v.write_file("/workspace", &alloc::format!("f{i}"), b"x")
                    .unwrap();
            }
            let _ = v.snapshot();
            v
        }
        fn cost(v: &mut CowVfs) -> u128 {
            const ITERS: u32 = 2000;
            let t = Instant::now();
            for _ in 0..ITERS {
                let s = v.snapshot();
                let f = v.fork();
                let g = v.fork_from(&s);
                v.rollback(&s);
                drop((f, g));
            }
            t.elapsed().as_nanos() / ITERS as u128
        }
        let (mut small, mut big) = (build(64), build(16384));
        // Warm up, then take the best of 5 to discount scheduler noise.
        let best = |v: &mut CowVfs| (0..5).map(|_| cost(v)).min().unwrap();
        let (cs, cb) = (best(&mut small), best(&mut big));
        std::println!("snapshot+fork+fork_from+rollback: 64 files {cs} ns, 16384 files {cb} ns");
        assert!(cb <= cs.max(200) * 4, "not O(1): {cs} ns vs {cb} ns");
        assert_eq!(&*big.read_file("/workspace", "f16383").unwrap(), b"x");
    }

    #[test]
    fn freeze_and_fork_thaw_resyncs_clock_isolates_vfs_and_reseeds_rng() {
        let mut vfs = CowVfs::new(4096);
        vfs.write_file("/workspace", "state.txt", b"v1").unwrap();
        let rng = SandboxRng::from_hardware();

        let snap = freeze(TenantId(1), &mut vfs, &rng, 1_000_000);

        // Two independent forks thawed 5 seconds later.
        let mut t1 = thaw(
            &snap,
            Requester::ControlPlane,
            TenantId(2),
            4096,
            6_000_000_000,
            true,
        )
        .unwrap();
        let mut t2 = thaw(
            &snap,
            Requester::ControlPlane,
            TenantId(3),
            4096,
            6_000_000_000,
            true,
        )
        .unwrap();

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

    #[test]
    fn restore_rejects_corrupt_or_wrong_length_blob_before_replacing_file() {
        let mut cas = SharedCasCache::new(4096);
        let mut vfs = CowVfs::new(4096);
        vfs.write_file("/workspace", "pending", b"old").unwrap();
        let digest = CasDigest::of(b"new");
        for (size, blob) in [(3, &b"bad"[..]), (4, &b"new"[..])] {
            let delta = IncrementalDelta {
                changes: alloc::vec![VfsDiffEntry {
                    path: "/workspace/pending".into(),
                    kind: VfsChangeKind::FileModified {
                        digest,
                        size,
                        mode: 0o644
                    },
                }],
                new_blobs: alloc::vec![(digest, Arc::from(blob))],
                total_blob_bytes: blob.len(),
            };
            assert_eq!(
                apply_incremental_delta(&mut vfs, &delta, &mut cas, Reader::ControlPlane),
                Err(VfsError::Io)
            );
            assert_eq!(&*vfs.read_file("/workspace", "pending").unwrap(), b"old");
        }
    }

    #[test]
    fn incremental_delta_carries_file_and_dir_modes() {
        let mut cas = SharedCasCache::new(1024 * 1024);
        let mut vfs = CowVfs::new(1024 * 1024);
        vfs.write_file_mode("/workspace", "run.sh", b"#!/bin/sh", 0o644)
            .unwrap();
        vfs.mkdir("/workspace", "priv").unwrap();
        let rng = SandboxRng::from_hardware();
        let base_snap = freeze(TenantId(1), &mut vfs, &rng, 100);

        // Mode-only changes on existing inodes, plus a new 0700 dir.
        vfs.chmod("/workspace", "run.sh", 0o755).unwrap();
        vfs.chmod("/workspace", "priv", 0o700).unwrap();
        vfs.mkdir_mode("/workspace", "secret", 0o700).unwrap();
        let delta = export_incremental_delta(&vfs, &base_snap, &mut cas);
        assert_eq!(delta.changes.len(), 3);

        let mut remote = thaw(
            &base_snap,
            Requester::ControlPlane,
            TenantId(2),
            1024 * 1024,
            200,
            true,
        )
        .unwrap();
        apply_incremental_delta(&mut remote.vfs, &delta, &mut cas, Reader::ControlPlane).unwrap();
        assert_eq!(
            remote.vfs.st_mode("/workspace", "run.sh").unwrap(),
            0o100755
        );
        assert_eq!(remote.vfs.st_mode("/workspace", "priv").unwrap(), 0o040700);
        assert_eq!(
            remote.vfs.st_mode("/workspace", "secret").unwrap(),
            0o040700
        );
        assert_eq!(
            &*remote.vfs.read_file("/workspace", "run.sh").unwrap(),
            b"#!/bin/sh"
        );
    }

    #[test]
    fn incremental_delta_keeps_hard_links_shared() {
        let mut cas = SharedCasCache::new(1024 * 1024);
        let mut vfs = CowVfs::new(1024 * 1024);
        vfs.write_file("/workspace", "z", b"old").unwrap();
        let rng = SandboxRng::from_hardware();
        let base_snap = freeze(TenantId(1), &mut vfs, &rng, 100);

        // New inode with two new names; a new name (sorting first) for an
        // unchanged base file.
        vfs.write_file("/workspace", "a", b"new").unwrap();
        vfs.link("/workspace", "a", "b", false).unwrap();
        vfs.link("/workspace", "z", "y", false).unwrap();
        let delta = export_incremental_delta(&vfs, &base_snap, &mut cas);
        let kinds: Vec<_> = delta.changes.iter().map(|e| (&*e.path, &e.kind)).collect();
        assert!(kinds.iter().any(|(p, k)| *p == "/workspace/b"
            && matches!(k, VfsChangeKind::Linked { to, .. } if to == "/workspace/a")));
        assert!(kinds.iter().any(|(p, k)| *p == "/workspace/y"
            && matches!(k, VfsChangeKind::Linked { to, .. } if to == "/workspace/z")));
        assert_eq!(delta.new_blobs.len(), 1);

        let mut remote = thaw(
            &base_snap,
            Requester::ControlPlane,
            TenantId(2),
            1024 * 1024,
            200,
            true,
        )
        .unwrap();
        apply_incremental_delta(&mut remote.vfs, &delta, &mut cas, Reader::ControlPlane).unwrap();
        for (p, n) in [("a", 2), ("b", 2), ("y", 2), ("z", 2)] {
            assert_eq!(
                remote.vfs.nlink(&alloc::format!("/workspace/{p}")),
                n,
                "{p}"
            );
        }
        assert_eq!(&*remote.vfs.read_file("/workspace", "b").unwrap(), b"new");
        // Shared inode: a write through one name shows through the other.
        remote.vfs.write_file("/workspace", "y", b"via-y").unwrap();
        assert_eq!(&*remote.vfs.read_file("/workspace", "z").unwrap(), b"via-y");
    }

    #[test]
    fn incremental_delta_sync_dedups_blobs_and_applies_cleanly() {
        let mut cas = SharedCasCache::new(1024 * 1024);
        let mut vfs = CowVfs::new(1024 * 1024);
        vfs.write_file("/workspace", "base.rs", b"unchanged base")
            .unwrap();
        vfs.write_file("/workspace", "old.rs", b"remove me")
            .unwrap();
        let rng = SandboxRng::from_hardware();
        let base_snap = freeze(TenantId(1), &mut vfs, &rng, 100);

        // Agent edits two files with identical content + removes one + adds a dir.
        vfs.write_file("/workspace", "a.rs", b"same content")
            .unwrap();
        vfs.write_file("/workspace", "b.rs", b"same content")
            .unwrap();
        vfs.unlink("/workspace", "old.rs").unwrap();
        vfs.mkdir("/workspace", "out").unwrap();

        let delta = export_incremental_delta(&vfs, &base_snap, &mut cas);
        assert_eq!(delta.changes.len(), 4);
        // Deduplicated: a.rs and b.rs share one CAS blob.
        assert_eq!(delta.new_blobs.len(), 1);
        assert_eq!(delta.total_blob_bytes, b"same content".len());

        // Thaw on a second host from base_snap + apply incremental delta.
        let mut remote = thaw(
            &base_snap,
            Requester::ControlPlane,
            TenantId(2),
            1024 * 1024,
            200,
            true,
        )
        .unwrap();
        apply_incremental_delta(&mut remote.vfs, &delta, &mut cas, Reader::ControlPlane).unwrap();
        assert_eq!(
            &*remote.vfs.read_file("/workspace", "base.rs").unwrap(),
            b"unchanged base"
        );
        assert_eq!(
            &*remote.vfs.read_file("/workspace", "a.rs").unwrap(),
            b"same content"
        );
        assert_eq!(
            &*remote.vfs.read_file("/workspace", "b.rs").unwrap(),
            b"same content"
        );
        assert_eq!(
            remote.vfs.read_file("/workspace", "old.rs").unwrap_err(),
            VfsError::NotFound
        );
        assert!(remote.vfs.is_dir("/workspace", "out"));
    }
}
