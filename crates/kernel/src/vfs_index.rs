//! Merged path index across CowVfs layers (K-a / K-b3).
//!
//! Every immutable `VfsLayer` carries a [`PathIndex`]: the merged view of
//! that layer and all its ancestors (whiteouts already applied). It is a
//! persistent hash array mapped trie with `Arc`-shared nodes, so:
//! * a lookup hashes the path once and visits at most
//!   [`LEVELS`](crate::vfs_index_step::LEVELS) branch nodes plus one leaf,
//!   whatever the layer depth or number of paths (ghost counter returned by
//!   [`PathIndex::get_counted`], bounded by the Verus-proved
//!   [`crate::vfs_index_step`] descent);
//! * freezing a layer path-copies only the entries it changed
//!   (O(|overlay| * LEVELS)), never the whole tree, and cloning an index for
//!   fork, snapshot or rollback is one `Arc` clone (O(1));
//! * the hash is keyed SipHash-1-3 with a per-boot random key, so tenants
//!   cannot choose paths that collide into one bucket.

use crate::vfs_index_step::{LEVELS, chunk, descend};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

enum Node<V> {
    /// `bitmap` bit `i` set: child `i` present at position
    /// `popcount(bitmap & ((1 << i) - 1))` of `kids`.
    Branch {
        bitmap: u32,
        kids: Vec<Arc<Node<V>>>,
    },
    /// Every key here has hash `hash` (more than one only on a full 64-bit
    /// collision).
    Leaf {
        hash: u64,
        items: Vec<(Box<str>, V)>,
    },
}

/// Persistent merged `path -> entry` map; cloning is O(1).
pub struct PathIndex<V> {
    root: Option<Arc<Node<V>>>,
    len: usize,
}

impl<V> Clone for PathIndex<V> {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            len: self.len,
        }
    }
}

impl<V> Default for PathIndex<V> {
    fn default() -> Self {
        Self { root: None, len: 0 }
    }
}

impl<V> core::fmt::Debug for PathIndex<V> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PathIndex").field("len", &self.len).finish()
    }
}

#[inline]
fn pos(bitmap: u32, idx: u32) -> usize {
    (bitmap & ((1u32 << idx) - 1)).count_ones() as usize
}

impl<V: Clone> PathIndex<V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn get(&self, key: &str) -> Option<&V> {
        self.get_counted(key).0
    }

    /// Lookup plus its ghost cost: the number of trie nodes visited. Never
    /// more than `LEVELS + 1`, independent of layer depth and index size.
    pub fn get_counted(&self, key: &str) -> (Option<&V>, u32) {
        let h = hash(key);
        let Some(mut node) = self.root.as_deref() else {
            return (None, 0);
        };
        let mut level = 0u32;
        let mut steps = 0u32;
        loop {
            steps += 1;
            match node {
                Node::Leaf { hash, items } => {
                    let v = if *hash == h {
                        items.iter().find(|(k, _)| &**k == key).map(|(_, v)| v)
                    } else {
                        None
                    };
                    return (v, steps);
                }
                Node::Branch { bitmap, kids } => {
                    let i = chunk(h, level);
                    if bitmap & (1 << i) == 0 {
                        return (None, steps);
                    }
                    node = &kids[pos(*bitmap, i)];
                    level = kid_level(level);
                }
            }
        }
    }

    /// Insert or replace `key` (path-copies at most `LEVELS + 1` nodes).
    pub fn insert(&mut self, key: &str, v: V) {
        let h = hash(key);
        let (root, added) = match self.root.take() {
            None => (
                Arc::new(Node::Leaf {
                    hash: h,
                    items: alloc::vec![(key.into(), v)],
                }),
                true,
            ),
            Some(r) => ins(&r, 0, h, key, v),
        };
        self.root = Some(root);
        self.len += usize::from(added);
    }

    /// Remove `key` if present (path-copies at most `LEVELS + 1` nodes).
    pub fn remove(&mut self, key: &str) {
        let Some(r) = self.root.take() else { return };
        let h = hash(key);
        let (root, removed) = rem(&r, 0, h, key);
        self.root = if removed { root } else { Some(r) };
        self.len -= usize::from(removed);
    }

    /// Every `(key, value)`, in unspecified order (tests, debugging).
    pub fn for_each(&self, mut f: impl FnMut(&str, &V)) {
        fn go<V>(n: &Node<V>, f: &mut impl FnMut(&str, &V)) {
            match n {
                Node::Leaf { items, .. } => items.iter().for_each(|(k, v)| f(k, v)),
                Node::Branch { kids, .. } => kids.iter().for_each(|k| go(k, f)),
            }
        }
        if let Some(r) = &self.root {
            go(r, &mut f);
        }
    }
}

/// The level a branch child at `level` is read at. `split` may build a
/// branch at the last level (hashes that differ only in its chunk); its
/// children are then leaves whose hash matches every chunk, so they are
/// equal-hash collision buckets and the level is never consulted again.
fn kid_level(level: u32) -> u32 {
    descend(level).unwrap_or(level)
}

/// A branch at `level` holding two leaves whose hashes differ.
fn split<V>(level: u32, a: Arc<Node<V>>, ha: u64, b: Arc<Node<V>>, hb: u64) -> Arc<Node<V>> {
    let (ia, ib) = (chunk(ha, level), chunk(hb, level));
    if ia == ib {
        let next = descend(level).expect("distinct 64-bit hashes differ in some 5-bit chunk");
        return Arc::new(Node::Branch {
            bitmap: 1 << ia,
            kids: alloc::vec![split(next, a, ha, b, hb)],
        });
    }
    let kids = if ia < ib {
        alloc::vec![a, b]
    } else {
        alloc::vec![b, a]
    };
    Arc::new(Node::Branch {
        bitmap: (1 << ia) | (1 << ib),
        kids,
    })
}

fn ins<V: Clone>(n: &Arc<Node<V>>, level: u32, h: u64, key: &str, v: V) -> (Arc<Node<V>>, bool) {
    match &**n {
        Node::Leaf { hash, items } if *hash == h => {
            let mut items = items.clone();
            let added = match items.iter_mut().find(|(k, _)| &**k == key) {
                Some(slot) => {
                    slot.1 = v;
                    false
                }
                None => {
                    items.push((key.into(), v));
                    true
                }
            };
            (Arc::new(Node::Leaf { hash: h, items }), added)
        }
        Node::Leaf { hash, .. } => {
            let new = Arc::new(Node::Leaf {
                hash: h,
                items: alloc::vec![(key.into(), v)],
            });
            (split(level, n.clone(), *hash, new, h), true)
        }
        Node::Branch { bitmap, kids } => {
            let i = chunk(h, level);
            let p = pos(*bitmap, i);
            // Exact capacity for one more kid: path copy is one allocation
            // per node, never a grow-and-free (snapshot_o1 counts frees).
            let mut kids = {
                let mut v = Vec::with_capacity(kids.len() + 1);
                v.extend(kids.iter().cloned());
                v
            };
            let added = if bitmap & (1 << i) != 0 {
                let (k, added) = ins(&kids[p], kid_level(level), h, key, v);
                kids[p] = k;
                added
            } else {
                kids.insert(
                    p,
                    Arc::new(Node::Leaf {
                        hash: h,
                        items: alloc::vec![(key.into(), v)],
                    }),
                );
                true
            };
            (
                Arc::new(Node::Branch {
                    bitmap: bitmap | (1 << i),
                    kids,
                }),
                added,
            )
        }
    }
}

/// `(new subtree or None if it became empty, removed?)`.
fn rem<V: Clone>(n: &Arc<Node<V>>, level: u32, h: u64, key: &str) -> (Option<Arc<Node<V>>>, bool) {
    match &**n {
        Node::Leaf { hash, items } => {
            if *hash != h || !items.iter().any(|(k, _)| &**k == key) {
                return (Some(n.clone()), false);
            }
            let items: Vec<_> = items.iter().filter(|(k, _)| &**k != key).cloned().collect();
            if items.is_empty() {
                (None, true)
            } else {
                (Some(Arc::new(Node::Leaf { hash: h, items })), true)
            }
        }
        Node::Branch { bitmap, kids } => {
            let i = chunk(h, level);
            if bitmap & (1 << i) == 0 {
                return (Some(n.clone()), false);
            }
            let p = pos(*bitmap, i);
            let (k, removed) = rem(&kids[p], kid_level(level), h, key);
            if !removed {
                return (Some(n.clone()), false);
            }
            let mut kids = kids.clone();
            let mut bitmap = *bitmap;
            match k {
                Some(k) => kids[p] = k,
                None => {
                    kids.remove(p);
                    bitmap &= !(1 << i);
                }
            }
            if kids.is_empty() {
                return (None, true);
            }
            // A lone leaf moves up (any level may hold a leaf).
            if kids.len() == 1 && matches!(*kids[0], Node::Leaf { .. }) {
                return (Some(kids.pop().unwrap()), true);
            }
            (Some(Arc::new(Node::Branch { bitmap, kids })), true)
        }
    }
}

static KEY: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// The per-boot SipHash key, drawn once from hardware entropy. Fixed for the
/// life of the kernel: every index built so far depends on it.
fn key() -> (u64, u64) {
    let k0 = KEY[0].load(Ordering::Acquire);
    if k0 != 0 {
        return (k0, KEY[1].load(Ordering::Acquire));
    }
    // A fresh kernel CSPRNG instance, used for these two words and dropped:
    // the key lives only in this kernel static, never in a tenant mapping,
    // VFS file or syscall result (inode numbers are not derived from it).
    let mut rng = crate::rng::SandboxRng::from_hardware();
    let k1 = rng.next_u64();
    let new0 = rng.next_u64() | 1;
    // KEY[1] before KEY[0]: a reader that sees KEY[0] != 0 sees the winner's
    // KEY[1] (only the CAS winner stores, and stores KEY[1] first).
    static INIT: AtomicU64 = AtomicU64::new(0);
    if INIT
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        KEY[1].store(k1, Ordering::Release);
        KEY[0].store(new0, Ordering::Release);
    }
    loop {
        let k0 = KEY[0].load(Ordering::Acquire);
        if k0 != 0 {
            return (k0, KEY[1].load(Ordering::Acquire));
        }
        core::hint::spin_loop();
    }
}

/// Keyed SipHash-1-3 of `s`.
pub fn hash(s: &str) -> u64 {
    #[cfg(test)]
    if let Some(f) = test_hash::FORCE.with(|f| f.get()) {
        return f(s);
    }
    let (k0, k1) = key();
    siphash13(k0, k1, s.as_bytes())
}

/// Test-only hash override (per test thread): forces collisions so tests
/// can show that a hit always compares the full path, never just the hash.
#[cfg(test)]
pub(crate) mod test_hash {
    extern crate std;
    std::thread_local! {
        pub(crate) static FORCE: core::cell::Cell<Option<fn(&str) -> u64>> =
            const { core::cell::Cell::new(None) };
    }
    /// Run `f` with every path hashing through `h`.
    pub(crate) fn with<R>(h: fn(&str) -> u64, f: impl FnOnce() -> R) -> R {
        FORCE.with(|c| c.set(Some(h)));
        let r = f();
        FORCE.with(|c| c.set(None));
        r
    }
    /// Every path collides on all 64 bits: one bucket at the root.
    pub(crate) fn constant(_: &str) -> u64 {
        0x5eed
    }
    /// Paths differ only in bit 63 (the last trie level's chunk): every
    /// split recurses to the deepest level, and equal hashes share buckets
    /// there.
    pub(crate) fn top_bit(s: &str) -> u64 {
        ((s.len() as u64 & 1) << 63) | 0x5eed
    }
}

fn siphash13(k0: u64, k1: u64, m: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;
    macro_rules! round {
        () => {
            v0 = v0.wrapping_add(v1);
            v1 = v1.rotate_left(13);
            v1 ^= v0;
            v0 = v0.rotate_left(32);
            v2 = v2.wrapping_add(v3);
            v3 = v3.rotate_left(16);
            v3 ^= v2;
            v0 = v0.wrapping_add(v3);
            v3 = v3.rotate_left(21);
            v3 ^= v0;
            v2 = v2.wrapping_add(v1);
            v1 = v1.rotate_left(17);
            v1 ^= v2;
            v2 = v2.rotate_left(32);
        };
    }
    let mut chunks = m.chunks_exact(8);
    for c in &mut chunks {
        let w = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
        v3 ^= w;
        round!();
        v0 ^= w;
    }
    let mut last = (m.len() as u64 & 0xff) << 56;
    for (i, b) in chunks.remainder().iter().enumerate() {
        last |= (*b as u64) << (8 * i);
    }
    v3 ^= last;
    round!();
    v0 ^= last;
    v2 ^= 0xff;
    round!();
    round!();
    round!();
    v0 ^ v1 ^ v2 ^ v3
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::string::String;

    /// Random insert/remove over 3000 keys, checked against a BTreeMap model
    /// after every operation.
    #[test]
    fn index_matches_btreemap_model() {
        let mut idx = PathIndex::new();
        let mut model = BTreeMap::new();
        let mut x = 0x1234_5678u64;
        for step in 0..20_000u32 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let k = alloc::format!("/w/{}", x % 3000);
            if x % 5 == 0 {
                idx.remove(&k);
                model.remove(&k);
            } else {
                idx.insert(&k, step);
                model.insert(k.clone(), step);
            }
            assert_eq!(idx.get(&k), model.get(&k));
            assert_eq!(idx.len(), model.len());
        }
        let mut n = 0;
        idx.for_each(|k, v| {
            assert_eq!(model.get(k), Some(v));
            n += 1;
        });
        assert_eq!(n, model.len());
    }

    #[test]
    fn clones_are_persistent() {
        let mut a = PathIndex::new();
        a.insert("/a", 1);
        let b = a.clone();
        a.insert("/a", 2);
        a.insert("/b", 3);
        a.remove("/a");
        assert_eq!(b.get("/a"), Some(&1));
        assert_eq!(b.get("/b"), None);
        assert_eq!(a.get("/a"), None);
        assert_eq!(a.get("/b"), Some(&3));
    }

    #[test]
    fn lookup_steps_bounded_independent_of_size() {
        let mut idx = PathIndex::new();
        let mut worst = 0;
        for n in 0..50_000u32 {
            let k: String = alloc::format!("/ws/src/{n}.rs");
            idx.insert(&k, n);
            if n % 997 == 0 {
                for m in [0, n / 2, n] {
                    let (v, s) = idx.get_counted(&alloc::format!("/ws/src/{m}.rs"));
                    assert_eq!(v, Some(&m));
                    worst = worst.max(s);
                }
            }
        }
        assert!(worst <= LEVELS + 1, "{worst}");
    }

    #[test]
    fn siphash13_matches_std_default_hasher() {
        // std's DefaultHasher::new() is SipHash-1-3 with key (0, 0); `write`
        // feeds raw bytes, so the outputs must agree for every length.
        extern crate std;
        use core::hash::Hasher;
        for n in 0..40usize {
            let m: Vec<u8> = (0..n as u8).map(|b| b.wrapping_mul(37)).collect();
            let mut h = std::collections::hash_map::DefaultHasher::new();
            h.write(&m);
            assert_eq!(siphash13(0, 0, &m), h.finish(), "len {n}");
        }
    }

    #[test]
    fn full_key_compared_under_forced_collisions() {
        for h in [test_hash::constant as fn(&str) -> u64, test_hash::top_bit] {
            test_hash::with(h, || {
                let mut idx = PathIndex::new();
                let mut model = BTreeMap::new();
                for i in 0..200u32 {
                    let k = alloc::format!("/t{}/{}", i % 7, i);
                    if i % 3 == 0 {
                        let gone = alloc::format!("/t{}/{}", (i + 1) % 7, i / 2);
                        idx.remove(&gone);
                        model.remove(&gone);
                    }
                    idx.insert(&k, i);
                    model.insert(k, i);
                    for j in 0..=i {
                        for q in [
                            alloc::format!("/t{}/{}", j % 7, j),
                            alloc::format!("/t{}/{}x", j % 7, j),
                        ] {
                            let (v, steps) = idx.get_counted(&q);
                            assert_eq!(v, model.get(&q), "{q}");
                            assert!(steps <= LEVELS + 1);
                        }
                    }
                }
                assert_eq!(idx.len(), model.len());
            });
        }
    }
}
