//! K-b3: snapshot allocator costs versus base size and private delta size.
//!
//! Ghost cost counter: a counting global allocator (lives here, outside the
//! `forbid(unsafe_code)` kernel crate) records every heap allocation, free
//! and allocated byte on the calling thread. Each op is run on workspaces that
//! differ only in data size (file count x file bytes, and number of frozen
//! layers). Compare counters after accounting for bounded HAMT spines.
//! Per-file copies or frees show up as a counter difference.
//! Wall time is not used, so the check is deterministic.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use kernel::rng::SandboxRng;
use kernel::sched::TenantId;
use kernel::snapshot::{Requester, freeze, thaw};
use kernel::vfs::CowVfs;

struct Counting;

thread_local! {
    static ON: Cell<bool> = const { Cell::new(false) };
    static ALLOCS: Cell<u64> = const { Cell::new(0) };
    static FREES: Cell<u64> = const { Cell::new(0) };
    static BYTES: Cell<u64> = const { Cell::new(0) };
}

fn bump(c: &'static std::thread::LocalKey<Cell<u64>>, n: u64) {
    let _ = c.try_with(|c| c.set(c.get() + n));
}
fn on() -> bool {
    ON.try_with(Cell::get).unwrap_or(false)
}

// SAFETY: forwards every call unchanged to `System`; only thread-local
// counters (const-initialised, no allocation) are touched besides.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        if on() {
            bump(&ALLOCS, 1);
            bump(&BYTES, l.size() as u64);
        }
        // SAFETY: caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if on() {
            bump(&FREES, 1);
        }
        // SAFETY: `p` was allocated by `System` with layout `l`.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        if on() {
            bump(&ALLOCS, 1);
            bump(&FREES, 1);
            bump(&BYTES, n as u64);
        }
        // SAFETY: caller upholds `GlobalAlloc::realloc`'s contract.
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// (allocations, frees, bytes allocated) while running `f`.
fn cost<R>(f: impl FnOnce() -> R) -> ((u64, u64, u64), R) {
    ALLOCS.with(|c| c.set(0));
    FREES.with(|c| c.set(0));
    BYTES.with(|c| c.set(0));
    ON.with(|c| c.set(true));
    let r = f();
    ON.with(|c| c.set(false));
    (
        (
            ALLOCS.with(Cell::get),
            FREES.with(Cell::get),
            BYTES.with(Cell::get),
        ),
        r,
    )
}

/// A workspace of `files` files of `bytes` bytes each, frozen into `layers`
/// stacked layers, plus one dirty (unfrozen) file: the caller's own delta,
/// identical in every workspace.
fn workspace(files: usize, bytes: usize, layers: usize) -> CowVfs {
    let mut v = CowVfs::new(usize::MAX);
    let data = vec![0x5a; bytes];
    for l in 0..layers {
        for i in (l..files).step_by(layers) {
            v.write_file("/workspace", &format!("f{i}"), &data).unwrap();
        }
        let _ = v.snapshot();
    }
    v.write_file("/workspace", "dirty", b"d").unwrap();
    v
}

type Costs = Vec<(&'static str, (u64, u64, u64))>;

fn measure(files: usize, bytes: usize, layers: usize) -> Costs {
    let mut out = Costs::new();
    // Thaw restores existing charges. Leave room for the two one-byte files.
    let quota = files * bytes + 2;
    let rng = SandboxRng::from_hardware();

    // freeze (CowVfs::snapshot inside), then a thaw-as-fork and a thaw-as-restore.
    let mut v = workspace(files, bytes, layers);
    let (c, snap) = cost(|| freeze(TenantId(1), &mut v, &rng, 1));
    out.push(("freeze", c));
    let (c, t) = cost(|| thaw(&snap, Requester::ControlPlane, TenantId(2), quota, 2, true));
    out.push(("thaw fork", c));
    let (c, _) = cost(|| drop(t));
    out.push(("drop thawed", c));
    let (c, t) = cost(|| thaw(&snap, Requester::ControlPlane, TenantId(1), quota, 2, false));
    out.push(("thaw restore", c));
    drop(t);

    // VFS-level fork / fork_from / rollback inside a thawed tenant (the
    // production path: a workspace is built once, frozen, and every agent
    // runs in a clone), each with the same one-file dirty delta.
    let mut t = thaw(&snap, Requester::ControlPlane, TenantId(3), quota, 2, true).unwrap();
    let v = &mut t.vfs;
    v.write_file("/workspace", "dirty", b"d").unwrap();
    let (c, f) = cost(|| v.fork());
    out.push(("vfs fork", c));
    drop(f);
    let (c, s) = cost(|| v.snapshot());
    out.push(("vfs snapshot", c));
    let (c, g) = cost(|| v.fork_from(&s));
    out.push(("vfs fork_from", c));
    drop(g);
    v.write_file("/workspace", "dirty2", b"d").unwrap();
    let (c, ()) = cost(|| v.rollback(&s));
    out.push(("vfs rollback", c));
    assert!(v.read_file("/workspace", "dirty2").is_err());
    assert_eq!(&*v.read_file("/workspace", "dirty").unwrap(), b"d");
    assert_eq!(
        &*v.read_file("/workspace", "f0").unwrap(),
        &vec![0x5a; bytes][..]
    );

    // First rollback shares the captured charge root, even on the builder.
    let mut b = workspace(files, bytes, layers);
    let s = b.snapshot();
    let (first, ()) = cost(|| b.rollback(&s));
    out.push(("builder clean rollback", first));
    b.write_file("/workspace", "dirty2", b"d").unwrap();
    let (c, ()) = cost(|| b.rollback(&s));
    out.push(("builder rollback after first", c));
    // Rolling back dirty2 drops its private charge-index path. Every branch
    // on that path frees its Arc and its kids Vec. Predict the exact count
    // independently from the fixture keys, not from the allocator results.
    // The captured root pins all siblings. No open descriptors in this gate.
    let mut index = kernel::vfs_index::PathIndex::default();
    for i in 0..files {
        index.insert(&format!("/workspace/f{i}"), ());
    }
    index.insert("/workspace/dirty", ());
    index.insert("/workspace/dirty2", ());
    let (hit, visits) = index.get_counted("/workspace/dirty2");
    assert!(hit.is_some() && (1..=kernel::vfs_index_step::LEVELS + 1).contains(&visits));
    for (op, (_, frees, _)) in &out {
        if matches!(*op, "vfs rollback" | "builder rollback after first") {
            // Ten non-branch frees in this one-file fixture (regression baseline).
            assert_eq!(*frees, 10 + 2 * u64::from(visits - 1), "{op}");
        }
    }
    out
}

/// Ops that seal the one-path dirty delta into a frozen layer (fork seals
/// the parent's delta first). Each changed
/// path also path-copies the merged lookup index's HAMT spine
/// (`kernel::vfs_index`). The spine is at most `LEVELS + 1` nodes (Verus
/// `vfs_index_step::max_branch_visits`), and its depth grows with the file
/// count up to that cap. So the cost is O(changed paths), independent of
/// bytes and layers, and only the bounded spine may differ by file count.
const SPINE_OPS: [&str; 3] = ["freeze", "vfs fork", "vfs snapshot"];

fn assert_spine_bounded(
    op: &str,
    cs: (u64, u64, u64),
    cb: (u64, u64, u64),
    files: usize,
    bytes: usize,
    layers: usize,
) {
    let levels = u64::from(kernel::vfs_index_step::LEVELS);
    // One changed path. Per extra branch level: an Arc'd node plus its kids
    // Vec (<= 32 Arc pointers), so 2 allocations and < 512 bytes.
    let ok = cb.0 >= cs.0
        && cb.0 - cs.0 <= 2 * levels
        && cb.1 == cs.1
        && cb.2 >= cs.2
        && cb.2 - cs.2 <= 512 * levels;
    assert!(
        ok,
        "{op} exceeds the index spine bound: {cs:?} vs {cb:?} at {files} files x {bytes} B, {layers} layers"
    );
    if files == 8 {
        // Same file count: bytes and layer depth must not matter at all.
        assert_eq!(
            cs, cb,
            "{op} depends on data size or layer depth at {bytes} B, {layers} layers"
        );
    }
}

#[test]
fn snapshot_ops_cost_independent_of_data_size() {
    let small = measure(8, 1, 1);
    for (files, bytes, layers) in [(4096, 1, 1), (8, 256 << 10, 1), (2048, 4096, 1), (8, 1, 64)] {
        let big = measure(files, bytes, layers);
        for ((op, cs), (_, cb)) in small.iter().zip(&big) {
            println!("{op}: small {cs:?} big({files} files x {bytes} B, {layers} layers) {cb:?}");
            if SPINE_OPS.contains(op) {
                assert_spine_bounded(op, *cs, *cb, files, bytes, layers);
                continue;
            }
            if matches!(*op, "vfs rollback" | "builder rollback after first") {
                assert_eq!((cs.0, cs.2), (cb.0, cb.2));
                continue;
            }
            assert_eq!(
                cs, cb,
                "{op} is not O(1): (allocs, frees, bytes) {cs:?} vs {cb:?} at {files} files x {bytes} B, {layers} layers"
            );
        }
    }
}

/// No open descriptors or orphans. Only the snapshot pins base payloads.
#[test]
fn rollback_raw_cost_by_base_and_dirty_paths() {
    let mut small = Vec::new();
    for files in [8, 4096] {
        let mut v = workspace(files, 1, 1);
        let base = v.snapshot();
        for (row, dirty) in [0u64, 1, 8, 64, 256].into_iter().enumerate() {
            let mut v = v.fork_from(&base);
            for i in 0..dirty {
                v.write_file("/workspace", &format!("new{i}"), b"x")
                    .unwrap();
            }
            let (raw, ()) = cost(|| v.rollback(&base));
            println!("rollback base={files} dirty={dirty}: {raw:?}");
            if files == 8 {
                small.push(raw);
            } else {
                assert_eq!(
                    raw, small[row],
                    "base-size dependence at {dirty} dirty paths"
                );
            }
            // Clean rollback measures root restoration without private payloads.
            // Dirty rollback includes all reclamation before rollback returns.
            assert_eq!((raw.0, raw.2), (1, 64));
            // At least one private payload per path. Allow one private charge
            // spine (Arc + child vector per level), plus leaf, payload, key
            // and overlay tree storage per inserted file. Shared branches
            // can reduce actual frees. No term proportional to base size.
            let per_path = 2 * u64::from(kernel::vfs_index_step::LEVELS) + 12;
            assert!((dirty..=dirty * per_path + 1).contains(&raw.1), "{raw:?}");
            for i in 0..dirty {
                assert!(v.read_file("/workspace", &format!("new{i}")).is_err());
            }
            assert_eq!(&*v.read_file("/workspace", "f0").unwrap(), &[0x5a]);
        }
    }
}
