//! Refinement of the merged layer index (`crate::vfs_index`) against the
//! layer walk it replaces, plus its ghost-counted cost bound. A child module
//! of `vfs` (test-only) so it can see `VfsState` and `VfsLayer`.

use super::*;
use crate::vfs_index_step::LEVELS;

/// Every path any op below touches, plus one never created.
const PATHS: [&str; 6] = ["/", "/a", "/b", "/d", "/d/x", "/nope"];

fn same(a: Option<&OverlayEntry>, b: Option<&OverlayEntry>) -> bool {
    format!("{a:?}") == format!("{b:?}")
}

fn check(v: &VfsState, ctx: &dyn core::fmt::Debug) {
    let base = v.base.as_deref();
    for p in PATHS {
        let (i, w) = (
            VfsState::lookup_in_layer(base, p),
            VfsState::lookup_walk(base, p),
        );
        assert!(same(i, w), "{p}: index {i:?} != walk {w:?} after {ctx:?}");
    }
    let n = base.map_or(0, |l| l.index.len());
    let mut walk = BTreeMap::new();
    let mut cur = base;
    while let Some(l) = cur {
        for (k, e) in &l.entries {
            walk.entry(k.clone())
                .or_insert(matches!(e, OverlayEntry::Whiteout));
        }
        cur = l.parent.as_deref();
    }
    let live = walk.values().filter(|w| !**w).count();
    assert_eq!(n, live, "index size != live merged entries after {ctx:?}");
}

fn apply(v: &mut VfsState, snaps: &mut Vec<VfsSnapshot>, op: u8) {
    let _ = match op {
        0 => v.write_file("/", "/a", b"1"),
        1 => v.write_file("/", "/b", b"22"),
        2 => v.unlink("/", "/a"),
        3 => v.mkdir("/", "/d"),
        4 => v.write_file("/", "/d/x", b"333"),
        5 => v.unlink("/", "/d/x"),
        6 => {
            snaps.push(v.snapshot());
            Ok(())
        }
        7 => {
            if let Some(s) = snaps.first() {
                v.rollback(&s.clone());
            }
            Ok(())
        }
        _ => {
            *v = v.fork();
            Ok(())
        }
    };
}

/// Exhaustive over every 6-op sequence of 9 ops (write, unlink, mkdir,
/// freeze, rollback, fork), plus a final freeze so every change lands in a
/// layer: after each op the index agrees with the walk on every path, and
/// its size equals the number of live merged entries.
#[test]
fn vfs_index_equals_layer_walk() {
    refine_all();
}

/// The same refinement with every path's hash forced to collide (one
/// bucket for all 64 bits, or splits down to the last level): a hit must
/// compare the whole path, so no path can alias another file's entry.
#[test]
fn vfs_index_equals_layer_walk_under_hash_collisions() {
    use crate::vfs_index::test_hash;
    test_hash::with(test_hash::constant, refine_all);
    test_hash::with(test_hash::top_bit, refine_all);
}

fn refine_all() {
    const OPS: u32 = 9;
    const LEN: u32 = 6;
    for code in 0..OPS.pow(LEN) {
        let mut v = VfsState::new(1 << 20);
        let mut snaps = Vec::new();
        let mut c = code;
        let mut seq = [0u8; LEN as usize];
        for i in 0..LEN as usize {
            seq[i] = (c % OPS) as u8;
            c /= OPS;
            apply(&mut v, &mut snaps, seq[i]);
            check(&v, &&seq[..=i]);
        }
        v.snapshot();
        check(&v, &seq);
    }
}

/// Ghost-counted cost: with 1..=256 stacked layers the walk visits up to
/// every layer, while the index visits at most `LEVELS + 1` nodes and the
/// same number for a path at the top or the bottom of the stack.
#[test]
fn vfs_lookup_cost_independent_of_layer_depth() {
    let mut v = VfsState::new(1 << 24);
    v.write_file("/", "/bottom", b"b").unwrap();
    v.snapshot();
    let layers0 = depth_of(v.base.as_deref());
    for depth in 1..=256u32 {
        v.write_file("/", &format!("/f{depth}"), b"x").unwrap();
        v.snapshot();
        let base = v.base.as_deref().unwrap();
        assert_eq!(depth_of(Some(base)), layers0 + depth);
        let (b, sb) = base.index.get_counted("/bottom");
        let (t, st) = base.index.get_counted(&format!("/f{depth}"));
        assert!(b.is_some() && t.is_some());
        assert!(
            sb <= LEVELS + 1 && st <= LEVELS + 1,
            "depth {depth}: {sb} {st}"
        );
    }
}

fn depth_of(mut cur: Option<&VfsLayer>) -> u32 {
    let mut n = 0;
    while let Some(l) = cur {
        n += 1;
        cur = l.parent.as_deref();
    }
    n
}
