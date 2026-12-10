//! Merged path index across CowVfs layers (K-a / K-b3).
//!
//! Every immutable `VfsLayer` carries a [`PathIndex`]: the merged view of
//! that layer and all its ancestors (whiteouts already applied). It is a
//! persistent hash array mapped trie with `Arc`-shared nodes, so:
//! * a lookup hashes the path once and visits at most
//!   [`LEVELS`](crate::vfs_index_step::LEVELS) branch nodes plus one leaf,
//!   whatever the layer depth or number of paths (ghost counter returned by
//!   [`PathIndex::get_counted`], proved `<= LEVELS + 1`);
//! * freezing a layer path-copies only the entries it changed
//!   (O(|overlay| * LEVELS)), never the whole tree, and cloning an index for
//!   fork, snapshot or rollback is one `Arc` clone (O(1));
//! * the hash is keyed SipHash-1-3 with a per-boot random key, so tenants
//!   cannot choose paths that collide into one bucket.
//!
//! This exact file is compiled by rustc into `kernel` and verified by Verus
//! (`scripts/verify-verus.sh`, crate root `crates/kernel/verus/vfs_index.rs`).
//! Verus proves the trie refines a map `path -> Option<V>` ([`abs`]) for every
//! history of inserts and removes, with no assumption on the hash function
//! beyond determinism (it is uninterpreted: any function, so full 64-bit
//! collisions are covered):
//! * `PathIndex::insert` makes `abs` exactly `old` with `key -> Some(v)`;
//! * `PathIndex::remove` makes `abs` exactly `old` with `key -> None`;
//! * `PathIndex::get_counted` returns exactly `abs[key]` (or none) and visits
//!   at most `LEVELS + 1` nodes;
//! * every reachable trie is well formed ([`wf`]): branch slots distinct and
//!   consistent with the hash chunk of every leaf below, leaf keys distinct
//!   and hashing to the leaf's bucket, branches only above the last level.
//!
//! Trusted (external_body, value-level): [`hash`] is a deterministic
//! function of the path (`hashf`), `Arc::<str>::from` keeps the bytes, and
//! `V::clone` returns an equal value (`OverlayEntry` derives `Clone`).

use crate::vfs_index_step::LEVELS;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg_attr(verus_keep_ghost, verus_verify)]
enum Node<V> {
    /// `(slot, child)`: the child holds every key whose hash chunk at this
    /// level is `slot` (slots distinct, at most 32).
    Branch { kids: Vec<(u32, Arc<Node<V>>)> },
    /// Every key here has hash `hash` (more than one only on a full 64-bit
    /// collision).
    Leaf {
        hash: u64,
        items: Vec<(Arc<str>, V)>,
    },
}

/// Persistent merged `path -> entry` map; cloning is O(1).
#[cfg_attr(verus_keep_ghost, verus_verify)]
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

#[cfg(verus_keep_ghost)]
verus! {

/// The path hash ([`hash`]): any deterministic function.
pub uninterp spec fn hashf(k: Seq<char>) -> u64;

spec fn chunk_s(h: u64, l: nat) -> u32 {
    ((h >> ((5 * l) as u64)) & 31u64) as u32
}

/// Index of the last element satisfying `p`, or -1.
spec fn last_idx<T>(s: Seq<T>, p: spec_fn(T) -> bool) -> int
    decreases s.len(),
{
    if s.len() == 0 { -1 } else if p(s.last()) { s.len() - 1 } else { last_idx(s.drop_last(), p) }
}

spec fn slot_is<V>(s: u32) -> spec_fn((u32, Arc<Node<V>>)) -> bool {
    |e: (u32, Arc<Node<V>>)| e.0 == s
}

spec fn key_is<V>(k: Seq<char>) -> spec_fn((Arc<str>, V)) -> bool {
    |e: (Arc<str>, V)| (*e.0)@ == k
}

/// The value the probe for key `k` (hash `h`) finds below `n` at `level`.
spec fn lookup<V>(n: Node<V>, level: nat, h: u64, k: Seq<char>) -> Option<V>
    decreases n,
{
    match n {
        Node::Leaf { hash, items } => {
            let i = last_idx(items@, key_is::<V>(k));
            if hash == h && 0 <= i < items@.len() { Some(items@[i].1) } else { None }
        }
        Node::Branch { kids } => {
            let i = last_idx(kids@, slot_is::<V>(chunk_s(h, level)));
            if 0 <= i < kids@.len() { lookup(*kids@[i].1, level + 1, h, k) } else { None }
        }
    }
}

spec fn lookup_opt<V>(n: Option<Arc<Node<V>>>, level: nat, h: u64, k: Seq<char>) -> Option<V> {
    match n { Some(m) => lookup(*m, level, h, k), None => None }
}

/// The abstract map an index root denotes, as a total function
/// `path -> Option<entry>`.
spec fn abs<V>(root: Option<Arc<Node<V>>>, k: Seq<char>) -> Option<V> {
    lookup_opt(root, 0, hashf(k), k)
}

impl<V> PathIndex<V> {
    /// Abstract map view: `path -> Option<entry>`.
    pub closed spec fn view_get(&self, k: Seq<char>) -> Option<V> {
        abs(self.root, k)
    }

    /// Representation invariant (every constructor builds `root: None`).
    pub closed spec fn inv(&self) -> bool {
        wf_opt(self.root)
    }
}

/// `x` is the hash of some leaf in `n`.
spec fn has_hash<V>(n: Node<V>, x: u64) -> bool
    decreases n,
{
    match n {
        Node::Leaf { hash, .. } => hash == x,
        Node::Branch { kids } => exists|i: int| 0 <= i < kids@.len() && has_hash(*(#[trigger] kids@[i]).1, x),
    }
}

spec fn distinct_slots<V>(kids: Seq<(u32, Arc<Node<V>>)>) -> bool {
    forall|i: int, j: int| 0 <= i < kids.len() && 0 <= j < kids.len() && i != j ==> kids[i].0 != kids[j].0
}

spec fn distinct_keys<V>(items: Seq<(Arc<str>, V)>) -> bool {
    forall|i: int, j: int| 0 <= i < items.len() && 0 <= j < items.len() && i != j ==> (*items[i].0)@ != (*items[j].0)@
}

spec fn leaf_wf<V>(hash: u64, items: Seq<(Arc<str>, V)>) -> bool {
    items.len() >= 1 && distinct_keys(items)
        && forall|i: int| 0 <= i < items.len() ==> hashf((*(#[trigger] items[i]).0)@) == hash
}

/// Structural invariant of a subtree rooted at trie `level`.
spec fn wf<V>(n: Node<V>, level: nat) -> bool
    decreases n,
{
    match n {
        Node::Leaf { hash, items } => leaf_wf(hash, items@),
        Node::Branch { kids } => {
            level < LEVELS && kids@.len() >= 1 && distinct_slots(kids@)
            && forall|i: int| 0 <= i < kids@.len() ==> {
                &&& wf(*(#[trigger] kids@[i]).1, level + 1)
                &&& forall|x: u64| has_hash(*kids@[i].1, x) ==> chunk_s(x, level) == kids@[i].0
            }
        }
    }
}

spec fn wf_opt<V>(n: Option<Arc<Node<V>>>) -> bool {
    match n { Some(m) => wf(*m, 0), None => true }
}

/// Every leaf hash in `n` agrees with `h` below `level`.
spec fn agree<V>(n: Node<V>, h: u64, level: nat) -> bool {
    forall|x: u64, j: nat| has_hash(n, x) && j < level ==> chunk_s(x, j) == chunk_s(h, j)
}

spec fn is_leaf<V>(n: Node<V>, h: u64) -> bool {
    match n { Node::Leaf { hash, items } => hash == h && leaf_wf(hash, items@), _ => false }
}

proof fn lemma_last_idx<T>(s: Seq<T>, p: spec_fn(T) -> bool)
    ensures
        -1 <= last_idx(s, p) < s.len(),
        last_idx(s, p) >= 0 ==> p(s[last_idx(s, p)]),
        forall|j: int| last_idx(s, p) < j < s.len() ==> !p(#[trigger] s[j]),
    decreases s.len(),
{
    if s.len() > 0 && !p(s.last()) {
        lemma_last_idx(s.drop_last(), p);
        assert forall|j: int| last_idx(s, p) < j < s.len() implies !p(#[trigger] s[j]) by {
            if j < s.len() - 1 { assert(s[j] == s.drop_last()[j]); }
        }
    }
}

/// With `p` true at exactly `j` (or nowhere, j == -1), last_idx is `j`.
proof fn lemma_last_idx_unique<T>(s: Seq<T>, p: spec_fn(T) -> bool, j: int)
    requires
        -1 <= j < s.len(),
        j >= 0 ==> p(s[j]),
        forall|i: int| 0 <= i < s.len() && i != j ==> !p(#[trigger] s[i]),
    ensures last_idx(s, p) == j,
{
    lemma_last_idx(s, p);
    let r = last_idx(s, p);
    if r != j {
        if r >= 0 { assert(!p(s[r])); }
        else { assert(!p(s[j])); }
    }
}

proof fn lemma_last_idx_ext<T>(s1: Seq<T>, s2: Seq<T>, p: spec_fn(T) -> bool)
    requires s1.len() == s2.len(), forall|j: int| 0 <= j < s1.len() ==> p(#[trigger] s1[j]) == p(s2[j]),
    ensures last_idx(s1, p) == last_idx(s2, p),
    decreases s1.len(),
{
    if s1.len() > 0 {
        assert(p(s1[s1.len() - 1]) == p(s2[s1.len() - 1]));
        assert forall|j: int| 0 <= j < s1.drop_last().len() implies p(#[trigger] s1.drop_last()[j]) == p(s2.drop_last()[j]) by {
            assert(s1.drop_last()[j] == s1[j]); assert(s2.drop_last()[j] == s2[j]);
        }
        lemma_last_idx_ext(s1.drop_last(), s2.drop_last(), p);
    }
}

proof fn lemma_push_idx<T>(s: Seq<T>, e: T, p: spec_fn(T) -> bool)
    ensures last_idx(s.push(e), p) == if p(e) { s.len() as int } else { last_idx(s, p) },
{
    assert(s.push(e).drop_last() =~= s);
}

proof fn lemma_remove_idx<T>(s: Seq<T>, p: spec_fn(T) -> bool, i: int)
    requires
        0 <= i < s.len(),
        forall|a: int, b: int| 0 <= a < s.len() && 0 <= b < s.len() && p(#[trigger] s[a]) && p(#[trigger] s[b]) ==> a == b,
    ensures
        ({
            let j = last_idx(s, p);
            last_idx(s.remove(i), p) == if j == i || j == -1 { -1 } else if j < i { j } else { j - 1 }
        }),
{
    lemma_last_idx(s, p);
    let j = last_idx(s, p);
    let t = s.remove(i);
    let nj = if j == i || j == -1 { -1 } else if j < i { j } else { j - 1 };
    assert forall|a: int| 0 <= a < t.len() && a != nj implies !p(#[trigger] t[a]) by {
        let sa = if a < i { a } else { a + 1 };
        assert(t[a] == s[sa]);
        if p(s[sa]) {
            assert(sa <= j);
            if j >= 0 { assert(p(s[j])); assert(sa == j); }
        }
    }
    if nj >= 0 { assert(t[nj] == s[j]); }
    lemma_last_idx_unique(t, p, nj);
}

proof fn lemma_item_idx<V>(s: Seq<(Arc<str>, V)>, k: Seq<char>, j: int)
    requires distinct_keys(s), 0 <= j < s.len(), (*s[j].0)@ == k,
    ensures last_idx(s, key_is::<V>(k)) == j,
{
    assert forall|i: int| 0 <= i < s.len() && i != j implies !key_is::<V>(k)(#[trigger] s[i]) by {}
    lemma_last_idx_unique(s, key_is::<V>(k), j);
}

proof fn lemma_chunk_raw(a: u64, b: u64, s: u64)
    requires ((a >> s) & 31u64) as u32 == ((b >> s) & 31u64) as u32,
    ensures (a >> s) & 31u64 == (b >> s) & 31u64,
{
    assert((a >> s) & 31u64 < 32) by (bit_vector);
    assert((b >> s) & 31u64 < 32) by (bit_vector);
}

/// Hashes equal in all `LEVELS` chunks are equal (13 * 5 >= 64 bits).
proof fn lemma_chunks_eq(a: u64, b: u64)
    requires forall|j: nat| j < LEVELS ==> chunk_s(a, j) == chunk_s(b, j),
    ensures a == b,
{
    assert(chunk_s(a, 0) == chunk_s(b, 0)); lemma_chunk_raw(a, b, 0u64);
    assert(chunk_s(a, 1) == chunk_s(b, 1)); lemma_chunk_raw(a, b, 5u64);
    assert(chunk_s(a, 2) == chunk_s(b, 2)); lemma_chunk_raw(a, b, 10u64);
    assert(chunk_s(a, 3) == chunk_s(b, 3)); lemma_chunk_raw(a, b, 15u64);
    assert(chunk_s(a, 4) == chunk_s(b, 4)); lemma_chunk_raw(a, b, 20u64);
    assert(chunk_s(a, 5) == chunk_s(b, 5)); lemma_chunk_raw(a, b, 25u64);
    assert(chunk_s(a, 6) == chunk_s(b, 6)); lemma_chunk_raw(a, b, 30u64);
    assert(chunk_s(a, 7) == chunk_s(b, 7)); lemma_chunk_raw(a, b, 35u64);
    assert(chunk_s(a, 8) == chunk_s(b, 8)); lemma_chunk_raw(a, b, 40u64);
    assert(chunk_s(a, 9) == chunk_s(b, 9)); lemma_chunk_raw(a, b, 45u64);
    assert(chunk_s(a, 10) == chunk_s(b, 10)); lemma_chunk_raw(a, b, 50u64);
    assert(chunk_s(a, 11) == chunk_s(b, 11)); lemma_chunk_raw(a, b, 55u64);
    assert(chunk_s(a, 12) == chunk_s(b, 12)); lemma_chunk_raw(a, b, 60u64);
    assert(a >> 0u64 == a && b >> 0u64 == b) by (bit_vector);
    assert(a == b) by (bit_vector)
    requires
      a & 31 == b & 31, (a >> 5u64) & 31 == (b >> 5u64) & 31, (a >> 10u64) & 31 == (b >> 10u64) & 31,
      (a >> 15u64) & 31 == (b >> 15u64) & 31, (a >> 20u64) & 31 == (b >> 20u64) & 31, (a >> 25u64) & 31 == (b >> 25u64) & 31,
      (a >> 30u64) & 31 == (b >> 30u64) & 31, (a >> 35u64) & 31 == (b >> 35u64) & 31, (a >> 40u64) & 31 == (b >> 40u64) & 31,
      (a >> 45u64) & 31 == (b >> 45u64) & 31, (a >> 50u64) & 31 == (b >> 50u64) & 31, (a >> 55u64) & 31 == (b >> 55u64) & 31,
      (a >> 60u64) & 31 == (b >> 60u64) & 31;
}

} // verus!

/// Bucket of `h` at trie `level` (`chunk_s`).
#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires level < LEVELS,
    ensures r == chunk_s(h, level as nat), r < 32,
))]
fn slot(h: u64, level: u32) -> u32 {
    #[cfg(verus_keep_ghost)]
    proof! {
        assert(((h >> ((level * 5) as u64)) & 31u64) < 32) by (bit_vector);
    }
    ((h >> (level * 5) as u64) & 31) as u32
}

#[inline]
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == ((**a)@ == b@),
))]
fn same(a: &Arc<str>, b: &str) -> bool {
    &**a == b
}

#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures (*r)@ == k@,
))]
fn arc_str(k: &str) -> Arc<str> {
    Arc::from(k)
}

#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == *e,
))]
fn clone_item<V: Clone>(e: &(Arc<str>, V)) -> (Arc<str>, V) {
    (e.0.clone(), e.1.clone())
}

/// Position of the kid with slot `s` (scanning from the end, as `lookup`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(i) => i as int == last_idx(kids@, slot_is::<V>(s)) && i < kids@.len(),
            None => last_idx(kids@, slot_is::<V>(s)) == -1,
        },
))]
fn find_kid<V>(kids: &Vec<(u32, Arc<Node<V>>)>, s: u32) -> Option<usize> {
    let mut i = kids.len();
    #[cfg(verus_keep_ghost)]
    proof! { assert(kids@.subrange(0, i as int) =~= kids@); }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= kids@.len(),
            last_idx(kids@, slot_is::<V>(s)) == last_idx(kids@.subrange(0, i as int), slot_is::<V>(s)),
        decreases i,
    ))]
    while i > 0 {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost sub = kids@.subrange(0, i as int); }
        if kids[i - 1].0 == s {
            #[cfg(verus_keep_ghost)]
            proof! { assert(sub.last() == kids@[i - 1]); }
            return Some(i - 1);
        }
        #[cfg(verus_keep_ghost)]
        proof! { assert(sub.drop_last() =~= kids@.subrange(0, i - 1)); }
        i -= 1;
    }
    None
}

/// Position of `key` in a leaf bucket.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        match r {
            Some(i) => i as int == last_idx(items@, key_is::<V>(key@)) && i < items@.len(),
            None => last_idx(items@, key_is::<V>(key@)) == -1,
        },
))]
fn find_item<V>(items: &Vec<(Arc<str>, V)>, key: &str) -> Option<usize> {
    let mut i = items.len();
    #[cfg(verus_keep_ghost)]
    proof! { assert(items@.subrange(0, i as int) =~= items@); }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= items@.len(),
            last_idx(items@, key_is::<V>(key@)) == last_idx(items@.subrange(0, i as int), key_is::<V>(key@)),
        decreases i,
    ))]
    while i > 0 {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost sub = items@.subrange(0, i as int); }
        if same(&items[i - 1].0, key) {
            #[cfg(verus_keep_ghost)]
            proof! { assert(sub.last() == items@[i - 1]); }
            return Some(i - 1);
        }
        #[cfg(verus_keep_ghost)]
        proof! { assert(sub.drop_last() =~= items@.subrange(0, i - 1)); }
        i -= 1;
    }
    None
}

/// Copy of a kid list with room for one more: path copy is one allocation
/// per node, never a grow-and-free (snapshot_o1 counts frees).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r@ == kids@,
))]
fn copy_kids<V>(kids: &Vec<(u32, Arc<Node<V>>)>) -> Vec<(u32, Arc<Node<V>>)> {
    let cap = if kids.len() < usize::MAX {
        kids.len() + 1
    } else {
        kids.len()
    };
    let mut out = Vec::with_capacity(cap);
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= kids@.len(), out@ == kids@.subrange(0, i as int),
        decreases kids@.len() - i,
    ))]
    while i < kids.len() {
        out.push((kids[i].0, kids[i].1.clone()));
        #[cfg(verus_keep_ghost)]
        proof! { assert(kids@.subrange(0, i + 1) =~= kids@.subrange(0, i as int).push(kids@[i as int])); }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! { assert(kids@.subrange(0, i as int) =~= kids@); }
    out
}

/// Copy of a leaf bucket with room for one more item.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r@ == items@,
))]
fn copy_items<V: Clone>(items: &Vec<(Arc<str>, V)>) -> Vec<(Arc<str>, V)> {
    let cap = if items.len() < usize::MAX {
        items.len() + 1
    } else {
        items.len()
    };
    let mut out = Vec::with_capacity(cap);
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= items@.len(), out@ == items@.subrange(0, i as int),
        decreases items@.len() - i,
    ))]
    while i < items.len() {
        out.push(clone_item(&items[i]));
        #[cfg(verus_keep_ghost)]
        proof! { assert(items@.subrange(0, i + 1) =~= items@.subrange(0, i as int).push(items@[i as int])); }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! { assert(items@.subrange(0, i as int) =~= items@); }
    out
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == (n is Leaf),
))]
fn is_leaf_node<V>(n: &Node<V>) -> bool {
    match n {
        Node::Leaf { .. } => true,
        _ => false,
    }
}

/// Lookup below `root` plus its ghost cost: trie nodes visited.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(*root, 0),
    ensures
        match r.0 { Some(v) => lookup(*root, 0, h, key@) == Some(*v), None => lookup(*root, 0, h, key@) is None },
        1 <= r.1 <= LEVELS + 1,
))]
fn get_in<'a, V>(root: &'a Node<V>, h: u64, key: &str) -> (Option<&'a V>, u32) {
    let mut node = root;
    let mut level: u32 = 0;
    let mut steps: u32 = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            wf(*node, level as nat), level <= LEVELS, steps == level,
            lookup(*node, level as nat, h, key@) == lookup(*root, 0, h, key@),
        decreases LEVELS - level,
    ))]
    loop {
        steps += 1;
        match node {
            Node::Leaf { hash, items } => {
                if *hash != h {
                    return (None, steps);
                }
                return match find_item(items, key) {
                    Some(i) => (Some(&items[i].1), steps),
                    None => (None, steps),
                };
            }
            Node::Branch { kids } => match find_kid(kids, slot(h, level)) {
                None => return (None, steps),
                Some(i) => {
                    node = &*kids[i].1;
                    level += 1;
                }
            },
        }
    }
}

/// A one-item leaf.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires hashf(key@) == h,
    ensures
        is_leaf(*r, h), forall|l: nat| wf(*r, l),
        forall|x: u64| has_hash(*r, x) <==> x == h,
        forall|l: nat, hk: u64, k: Seq<char>| lookup(*r, l, hk, k) == if hk == h && k == key@ { Some(v) } else { None },
))]
fn leaf1<V>(h: u64, key: &str, v: V) -> Arc<Node<V>> {
    let mut items = Vec::with_capacity(1);
    items.push((arc_str(key), v));
    #[cfg(verus_keep_ghost)]
    proof_decl! { let ghost o = items@; }
    let r = Arc::new(Node::Leaf { hash: h, items });
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|l: nat, hk: u64, k: Seq<char>| lookup(*r, l, hk, k) == if hk == h && k == key@ { Some(v) } else { None } by {
            lemma_push_idx(Seq::<(Arc<str>, V)>::empty(), o[0], key_is::<V>(k));
            assert(Seq::<(Arc<str>, V)>::empty().push(o[0]) == o);
        }
    }
    r
}

/// Two leaves with distinct hashes that agree below `level`, placed under a
/// fresh chain of branches down to the first level where they differ.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        level <= LEVELS, ha != hb, is_leaf(*a, ha), is_leaf(*b, hb),
        forall|j: nat| j < level ==> chunk_s(ha, j) == chunk_s(hb, j),
    ensures
        wf(*r, level as nat),
        forall|x: u64| has_hash(*r, x) ==> x == ha || x == hb,
        forall|hk: u64, k: Seq<char>| lookup(*r, level as nat, hk, k)
            == if hk == ha { lookup(*a, 0, hk, k) } else if hk == hb { lookup(*b, 0, hk, k) } else { None },
    decreases LEVELS - level,
))]
fn split<V>(level: u32, a: Arc<Node<V>>, ha: u64, b: Arc<Node<V>>, hb: u64) -> Arc<Node<V>> {
    if level == LEVELS {
        // Unreachable: hashes equal in every chunk are equal.
        #[cfg(verus_keep_ghost)]
        proof! { lemma_chunks_eq(ha, hb); }
        return a;
    }
    let ia = slot(ha, level);
    let ib = slot(hb, level);
    let mut kids: Vec<(u32, Arc<Node<V>>)> = Vec::with_capacity(2);
    if ia == ib {
        let child = split(level + 1, a, ha, b, hb);
        kids.push((ia, child));
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost ks = kids@; }
        let r = Arc::new(Node::Branch { kids });
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(ks[0].1 == child);
            assert forall|x: u64| has_hash(*r, x) implies x == ha || x == hb by {
                let j = choose|j: int| 0 <= j < ks.len() && has_hash(*(#[trigger] ks[j]).1, x);
                assert(j == 0);
            }
            assert forall|hk: u64, k: Seq<char>| lookup(*r, level as nat, hk, k)
                == if hk == ha { lookup(*a, 0, hk, k) } else if hk == hb { lookup(*b, 0, hk, k) } else { None } by {
                let c = chunk_s(hk, level as nat);
                if c == ia {
                    lemma_last_idx_unique(ks, slot_is::<V>(c), 0);
                    assert(lookup(*r, level as nat, hk, k) == lookup(*child, level as nat + 1, hk, k));
                } else {
                    lemma_last_idx_unique(ks, slot_is::<V>(c), -1);
                    assert(hk != ha && hk != hb);
                }
            }
            assert(distinct_slots(ks));
            assert forall|i: int| 0 <= i < ks.len() implies {
                &&& wf(*(#[trigger] ks[i]).1, level as nat + 1)
                &&& forall|x: u64| has_hash(*ks[i].1, x) ==> chunk_s(x, level as nat) == ks[i].0
            } by {
                assert(i == 0);
            }
        }
        r
    } else {
        kids.push((ia, a));
        kids.push((ib, b));
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost ks = kids@; }
        let r = Arc::new(Node::Branch { kids });
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(ks[0].1 == a && ks[1].1 == b && ks[0].0 == ia && ks[1].0 == ib);
            assert(has_hash(*a, ha) && has_hash(*b, hb));
            assert forall|x: u64| has_hash(*r, x) implies x == ha || x == hb by {
                let j = choose|j: int| 0 <= j < ks.len() && has_hash(*(#[trigger] ks[j]).1, x);
            }
            assert forall|hk: u64, k: Seq<char>| lookup(*r, level as nat, hk, k)
                == if hk == ha { lookup(*a, 0, hk, k) } else if hk == hb { lookup(*b, 0, hk, k) } else { None } by {
                let c = chunk_s(hk, level as nat);
                if c == ia { lemma_last_idx_unique(ks, slot_is::<V>(c), 0); }
                else if c == ib { lemma_last_idx_unique(ks, slot_is::<V>(c), 1); }
                else { lemma_last_idx_unique(ks, slot_is::<V>(c), -1); }
                assert(lookup(*a, level as nat + 1, hk, k) == (if hk == ha { lookup(*a, 0, hk, k) } else { None }));
                assert(lookup(*b, level as nat + 1, hk, k) == (if hk == hb { lookup(*b, 0, hk, k) } else { None }));
            }
            assert forall|i: int| 0 <= i < ks.len() implies {
                &&& wf(*(#[trigger] ks[i]).1, level as nat + 1)
                &&& forall|x: u64| has_hash(*ks[i].1, x) ==> chunk_s(x, level as nat) == ks[i].0
            } by {}
        }
        r
    }
}

/// Persistent insert-or-replace below `n` (which sits at trie `level`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(**n, level as nat), level <= LEVELS, agree(**n, h, level as nat), hashf(key@) == h,
    ensures
        wf(*r.0, level as nat),
        forall|x: u64| has_hash(*r.0, x) ==> has_hash(**n, x) || x == h,
        forall|hk: u64, k: Seq<char>| lookup(*r.0, level as nat, hk, k)
            == if hk == h && k == key@ { Some(v) } else { lookup(**n, level as nat, hk, k) },
        r.1 == lookup(**n, level as nat, h, key@).is_none(),
    decreases **n,
))]
fn ins<V: Clone>(n: &Arc<Node<V>>, level: u32, h: u64, key: &str, v: V) -> (Arc<Node<V>>, bool) {
    match &**n {
        Node::Leaf { hash, items } => {
            if *hash == h {
                let mut out = copy_items(items);
                let found = find_item(items, key);
                let added;
                match found {
                    Some(i) => {
                        let ka = arc_str(key);
                        #[cfg(verus_keep_ghost)]
                        proof_decl! { let ghost gk = ka; }
                        out[i] = (ka, v);
                        #[cfg(verus_keep_ghost)]
                        proof! { assert(out@[i as int].0 == gk); }
                        added = false;
                    }
                    None => {
                        let ka = arc_str(key);
                        out.push((ka, v));
                        added = true;
                    }
                }
                #[cfg(verus_keep_ghost)]
                proof_decl! { let ghost o = out@; }
                let r = Arc::new(Node::Leaf {
                    hash: h,
                    items: out,
                });
                #[cfg(verus_keep_ghost)]
                proof! {
                    let s = items@;
                    assert(match *r { Node::Leaf { hash: rh, items: ri } => rh == h && ri@ == o, _ => false });
                    lemma_last_idx(s, key_is::<V>(key@));
                    match found {
                        Some(i) => {
                            assert(distinct_keys(o)) by {
                                assert forall|a: int, b: int| 0 <= a < o.len() && 0 <= b < o.len() && a != b
                                    implies (*o[a].0)@ != (*o[b].0)@ by {
                                    if a != i && b != i { assert(o[a] == s[a] && o[b] == s[b]); }
                                    else if a == i { assert(o[b] == s[b]); assert(s[i as int].0 == s[i as int].0); }
                                    else { assert(o[a] == s[a]); }
                                }
                            }
                            assert forall|hk: u64, k: Seq<char>| lookup(*r, level as nat, hk, k)
                                == if hk == h && k == key@ { Some(v) } else { lookup(**n, level as nat, hk, k) } by {
                                if k == key@ {
                                    assert((*o[i as int].0)@ == key@);
                                    lemma_item_idx(o, k, i as int);
                                    lemma_item_idx(s, k, i as int);
                                }
                                else {
                                    assert forall|j: int| 0 <= j < o.len() implies key_is::<V>(k)(#[trigger] o[j]) == key_is::<V>(k)(s[j]) by {
                                        if j != i { assert(o[j] == s[j]); }
                                    }
                                    lemma_last_idx_ext(o, s, key_is::<V>(k));
                                    let j = last_idx(s, key_is::<V>(k));
                                    lemma_last_idx(s, key_is::<V>(k));
                                    if j >= 0 { assert(j != i); }
                                }
                            }
                        }
                        None => {
                            assert(distinct_keys(o)) by {
                                assert forall|a: int, b: int| 0 <= a < o.len() && 0 <= b < o.len() && a != b
                                    implies (*o[a].0)@ != (*o[b].0)@ by {
                                    if a < s.len() && b < s.len() { assert(o[a] == s[a] && o[b] == s[b]); }
                                    else if a < s.len() { assert(o[a] == s[a]); assert(!key_is::<V>(key@)(s[a])); }
                                    else { assert(o[b] == s[b]); assert(!key_is::<V>(key@)(s[b])); }
                                }
                            }
                            assert(o == s.push(o.last()));
                            assert forall|hk: u64, k: Seq<char>| lookup(*r, level as nat, hk, k)
                                == if hk == h && k == key@ { Some(v) } else { lookup(**n, level as nat, hk, k) } by {
                                lemma_push_idx(s, o.last(), key_is::<V>(k));
                                assert(o.last().1 == v);
                                assert((*o.last().0)@ == key@);
                                if k == key@ { assert(last_idx(o, key_is::<V>(k)) == s.len()); }
                                else {
                                    assert(last_idx(o, key_is::<V>(k)) == last_idx(s, key_is::<V>(k)));
                                    lemma_last_idx(s, key_is::<V>(k));
                                    let j = last_idx(s, key_is::<V>(k));
                                    if j >= 0 { assert(o[j] == s[j]); }
                                }
                            }
                        }
                    }
                    assert(leaf_wf(h, o));
                }
                (r, added)
            } else {
                let new = leaf1(h, key, v);
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(has_hash(**n, *hash));
                    assert(is_leaf(**n, *hash));
                }
                let r = split(level, n.clone(), *hash, new, h);
                (r, true)
            }
        }
        Node::Branch { kids } => {
            let s = slot(h, level);
            let mut out = copy_kids(kids);
            match find_kid(kids, s) {
                Some(i) => {
                    let child = &kids[i].1;
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        let ks = kids@;
                        lemma_last_idx(ks, slot_is::<V>(s));
                        assert(wf(**child, level as nat + 1));
                        assert forall|x: u64, j: nat| has_hash(**child, x) && j < level as nat + 1
                            implies chunk_s(x, j) == chunk_s(h, j) by {
                            assert(has_hash(**n, x));
                            if j == level as nat { assert(chunk_s(x, level as nat) == ks[i as int].0); }
                        }
                    }
                    let (c2, added) = ins(child, level + 1, h, key, v);
                    out[i] = (s, c2);
                    let r = Arc::new(Node::Branch { kids: out });
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        let ks = kids@;
                        let o = out@;
                        assert(distinct_slots(o)) by {
                            assert forall|a: int, b: int| 0 <= a < o.len() && 0 <= b < o.len() && a != b
                                implies o[a].0 != o[b].0 by {
                                assert(o[a].0 == ks[a].0 && o[b].0 == ks[b].0);
                            }
                        }
                        assert forall|j: int| 0 <= j < o.len() implies {
                            &&& wf(*(#[trigger] o[j]).1, level as nat + 1)
                            &&& forall|x: u64| has_hash(*o[j].1, x) ==> chunk_s(x, level as nat) == o[j].0
                        } by {
                            if j != i { assert(o[j] == ks[j]); }
                        }
                        assert forall|x: u64| has_hash(*r, x) implies has_hash(**n, x) || x == h by {
                            let j = choose|j: int| 0 <= j < o.len() && has_hash(*(#[trigger] o[j]).1, x);
                            if j != i { assert(o[j] == ks[j]); assert(has_hash(*ks[j].1, x)); }
                            else { assert(o[j].1 == c2); if x != h { assert(has_hash(*ks[j].1, x)); } }
                        }
                        assert forall|hk: u64, k: Seq<char>| lookup(*r, level as nat, hk, k)
                            == if hk == h && k == key@ { Some(v) } else { lookup(**n, level as nat, hk, k) } by {
                            let c = chunk_s(hk, level as nat);
                            lemma_last_idx(ks, slot_is::<V>(s));
                            assert forall|j: int| 0 <= j < o.len() implies slot_is::<V>(c)(#[trigger] o[j]) == slot_is::<V>(c)(ks[j]) by {
                                if j != i { assert(o[j] == ks[j]); }
                            }
                            lemma_last_idx_ext(o, ks, slot_is::<V>(c));
                            lemma_last_idx(ks, slot_is::<V>(c));
                            let j = last_idx(ks, slot_is::<V>(c));
                            if c == s {
                                assert(j == i);
                                assert(o[j].1 == c2);
                                assert(lookup(*r, level as nat, hk, k) == lookup(*c2, level as nat + 1, hk, k));
                                assert(lookup(**n, level as nat, hk, k) == lookup(**child, level as nat + 1, hk, k));
                            } else {
                                assert(hk != h);
                                if j >= 0 { assert(o[j] == ks[j]); }
                            }
                        }
                    }
                    (r, added)
                }
                None => {
                    let leaf = leaf1(h, key, v);
                    out.push((s, leaf));
                    let r = Arc::new(Node::Branch { kids: out });
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        let ks = kids@;
                        let o = out@;
                        lemma_last_idx(ks, slot_is::<V>(s));
                        assert(o == ks.push(o.last()));
                        assert(distinct_slots(o)) by {
                            assert forall|a: int, b: int| 0 <= a < o.len() && 0 <= b < o.len() && a != b
                                implies o[a].0 != o[b].0 by {
                                if a < ks.len() { assert(o[a] == ks[a]); assert(!slot_is::<V>(s)(ks[a])); }
                                if b < ks.len() { assert(o[b] == ks[b]); assert(!slot_is::<V>(s)(ks[b])); }
                            }
                        }
                        assert forall|j: int| 0 <= j < o.len() implies {
                            &&& wf(*(#[trigger] o[j]).1, level as nat + 1)
                            &&& forall|x: u64| has_hash(*o[j].1, x) ==> chunk_s(x, level as nat) == o[j].0
                        } by {
                            if j < ks.len() { assert(o[j] == ks[j]); }
                        }
                        assert forall|x: u64| has_hash(*r, x) implies has_hash(**n, x) || x == h by {
                            let j = choose|j: int| 0 <= j < o.len() && has_hash(*(#[trigger] o[j]).1, x);
                            if j < ks.len() { assert(o[j] == ks[j]); }
                        }
                        assert forall|hk: u64, k: Seq<char>| lookup(*r, level as nat, hk, k)
                            == if hk == h && k == key@ { Some(v) } else { lookup(**n, level as nat, hk, k) } by {
                            let c = chunk_s(hk, level as nat);
                            lemma_push_idx(ks, o.last(), slot_is::<V>(c));
                            lemma_last_idx(ks, slot_is::<V>(c));
                            assert(o.last().1 == leaf);
                            assert(lookup(*leaf, level as nat + 1, hk, k) == if hk == h && k == key@ { Some(v) } else { None });
                            if hk == h { assert(c == s); }
                        }
                    }
                    (r, true)
                }
            }
        }
    }
}

/// Persistent remove below `n` at `level`. `None`: the subtree became empty.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires wf(**n, level as nat), level <= LEVELS,
    ensures
        r.1 == lookup(**n, level as nat, h, key@).is_some(),
        !r.1 ==> r.0 == Some(*n),
        r.0 matches Some(m) ==> wf(*m, level as nat) && forall|x: u64| has_hash(*m, x) ==> has_hash(**n, x),
        forall|hk: u64, k: Seq<char>| lookup_opt(r.0, level as nat, hk, k)
            == if hk == h && k == key@ { None } else { lookup(**n, level as nat, hk, k) },
    decreases **n,
))]
fn rem<V: Clone>(n: &Arc<Node<V>>, level: u32, h: u64, key: &str) -> (Option<Arc<Node<V>>>, bool) {
    match &**n {
        Node::Leaf { hash, items } => {
            if *hash != h {
                return (Some(n.clone()), false);
            }
            let i = match find_item(items, key) {
                None => {
                    return (Some(n.clone()), false);
                }
                Some(i) => i,
            };
            let mut out = copy_items(items);
            out.remove(i);
            #[cfg(verus_keep_ghost)]
            proof! {
                let s = items@;
                lemma_last_idx(s, key_is::<V>(key@));
                assert forall|k: Seq<char>| #![auto] last_idx(out@, key_is::<V>(k)) == {
                    let j = last_idx(s, key_is::<V>(k));
                    if j == i || j == -1 { -1 } else if j < i { j } else { j - 1 }
                } by {
                    lemma_remove_idx(s, key_is::<V>(k), i as int);
                }
            }
            if out.len() == 0 {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert forall|hk: u64, k: Seq<char>| lookup(**n, level as nat, hk, k).is_some() implies hk == h && k == key@ by {
                        let j = last_idx(items@, key_is::<V>(k));
                        lemma_last_idx(items@, key_is::<V>(k));
                        if k != key@ { assert(items@.len() == 1); assert(j == i); }
                    }
                }
                return (None, true);
            }
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost o = out@; }
            let r = Arc::new(Node::Leaf {
                hash: h,
                items: out,
            });
            #[cfg(verus_keep_ghost)]
            proof! {
                let s = items@;
                assert(distinct_keys(o)) by {
                    assert forall|a: int, b: int| 0 <= a < o.len() && 0 <= b < o.len() && a != b
                        implies (*o[a].0)@ != (*o[b].0)@ by {
                        let sa = if a < i { a } else { a + 1 };
                        let sb = if b < i { b } else { b + 1 };
                        assert(o[a] == s[sa] && o[b] == s[sb]);
                    }
                }
                assert forall|a: int| 0 <= a < o.len() implies hashf((*(#[trigger] o[a]).0)@) == h by {
                    let sa = if a < i { a } else { a + 1 };
                    assert(o[a] == s[sa]);
                }
                assert forall|hk: u64, k: Seq<char>| lookup_opt(Some(r), level as nat, hk, k)
                    == if hk == h && k == key@ { None } else { lookup(**n, level as nat, hk, k) } by {
                    let j = last_idx(s, key_is::<V>(k));
                    lemma_last_idx(s, key_is::<V>(k));
                    if k == key@ { assert(j == i); }
                    else if j > i { assert(o[j - 1] == s[j]); }
                    else if j >= 0 { assert(o[j] == s[j]); }
                }
            }
            (Some(r), true)
        }
        Node::Branch { kids } => {
            let s = slot(h, level);
            let i = match find_kid(kids, s) {
                None => {
                    return (Some(n.clone()), false);
                }
                Some(i) => i,
            };
            let (c2, removed) = rem(&kids[i].1, level + 1, h, key);
            #[cfg(verus_keep_ghost)]
            proof! {
                lemma_last_idx(kids@, slot_is::<V>(s));
                assert(lookup(**n, level as nat, h, key@) == lookup(*kids@[i as int].1, level as nat + 1, h, key@));
            }
            if !removed {
                return (Some(n.clone()), false);
            }
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost ks = kids@; }
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost child = kids@[i as int].1; }
            let mut out = copy_kids(kids);
            let gone = c2.is_none();
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost gc2 = c2; }
            match c2 {
                Some(c) => {
                    out[i] = (s, c);
                }
                None => {
                    out.remove(i);
                }
            }
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost o = out@; }
            #[cfg(verus_keep_ghost)]
            proof! {
                assert forall|a: int| 0 <= a < o.len() implies {
                    &&& #[trigger] o[a] == if gone { if a < i { ks[a] } else { ks[a + 1] } } else if a == i { (s, o[a].1) } else { ks[a] }
                } by {}
                // Slot `c` resolves in `o` like `ks`, except `s` disappears when the child went empty.
                assert forall|c: u32| #![auto] last_idx(o, slot_is::<V>(c)) == {
                    let j = last_idx(ks, slot_is::<V>(c));
                    if !gone { j } else if j == i || j == -1 { -1 } else if j < i { j } else { j - 1 }
                } by {
                    if gone {
                        lemma_remove_idx(ks, slot_is::<V>(c), i as int);
                    } else {
                        assert forall|j: int| 0 <= j < o.len() implies slot_is::<V>(c)(#[trigger] o[j]) == slot_is::<V>(c)(ks[j]) by {}
                        lemma_last_idx_ext(o, ks, slot_is::<V>(c));
                    }
                }
                assert forall|a: int| 0 <= a < o.len() implies {
                    &&& wf(*(#[trigger] o[a]).1, level as nat + 1)
                    &&& forall|x: u64| has_hash(*o[a].1, x) ==> has_hash(**n, x) && chunk_s(x, level as nat) == o[a].0
                } by {
                    let sa = if gone { if a < i { a } else { a + 1 } } else { a };
                    if gone || a != i {
                        assert(o[a] == ks[sa]);
                        assert forall|x: u64| has_hash(*o[a].1, x) implies has_hash(**n, x) && chunk_s(x, level as nat) == o[a].0 by {
                            assert(has_hash(*ks[sa].1, x));
                        }
                    }
                    else {
                        assert forall|x: u64| has_hash(*o[a].1, x) implies has_hash(**n, x) && chunk_s(x, level as nat) == o[a].0 by {
                            assert(has_hash(*child, x));
                        }
                    }
                }
                assert(distinct_slots(o)) by {
                    assert forall|a: int, b: int| 0 <= a < o.len() && 0 <= b < o.len() && a != b
                        implies o[a].0 != o[b].0 by {
                        if gone {
                            let sa = if a < i { a } else { a + 1 };
                            let sb = if b < i { b } else { b + 1 };
                            assert(o[a] == ks[sa] && o[b] == ks[sb]);
                        } else {
                            assert(o[a].0 == ks[a].0 && o[b].0 == ks[b].0);
                        }
                    }
                }
            }
            if out.len() == 0 {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert forall|hk: u64, k: Seq<char>| lookup_opt(None, level as nat, hk, k)
                        == if hk == h && k == key@ { None } else { lookup(**n, level as nat, hk, k) } by {
                        let c = chunk_s(hk, level as nat);
                        lemma_last_idx(ks, slot_is::<V>(c));
                        let j = last_idx(ks, slot_is::<V>(c));
                        if j >= 0 { assert(j == i); }
                        if j == i as int {
                            assert(lookup(**n, level as nat, hk, k) == lookup(*child, level as nat + 1, hk, k));
                            assert(lookup_opt(gc2, level as nat + 1, hk, k)
                                == if hk == h && k == key@ { None } else { lookup(*child, level as nat + 1, hk, k) });
                        }

                    }
                }
                return (None, true);
            }
            if out.len() == 1 && is_leaf_node(&*out[0].1) {
                let leaf = out[0].1.clone();
                #[cfg(verus_keep_ghost)]
                proof! {
                    let x = match *leaf { Node::Leaf { hash, .. } => hash, _ => 0 };
                    assert(has_hash(*leaf, x));
                    assert forall|y: u64| has_hash(*leaf, y) implies has_hash(**n, y) by {}
                    assert forall|hk: u64, k: Seq<char>| lookup_opt(Some(leaf), level as nat, hk, k)
                        == if hk == h && k == key@ { None } else { lookup(**n, level as nat, hk, k) } by {
                        let c = chunk_s(hk, level as nat);
                        lemma_last_idx(ks, slot_is::<V>(c));
                        lemma_last_idx(o, slot_is::<V>(c));
                        assert(lookup(*leaf, level as nat, hk, k) == lookup(*leaf, level as nat + 1, hk, k));
                        let j = last_idx(ks, slot_is::<V>(c));
                        if j == i as int {
                            assert(lookup(**n, level as nat, hk, k) == lookup(*child, level as nat + 1, hk, k));
                            assert(lookup_opt(gc2, level as nat + 1, hk, k)
                                == if hk == h && k == key@ { None } else { lookup(*child, level as nat + 1, hk, k) });
                        }
                        assert(o.len() == 1);
                        assert(o[0].1 == leaf);
                        if j >= 0 && j != i { if gone && j > i { assert(o[j - 1] == ks[j]); } else { assert(o[j] == ks[j]); } }
                        if hk == x { assert(c == o[0].0); }
                        else { assert(lookup(*leaf, level as nat, hk, k) is None); }
                    }
                }
                return (Some(leaf), true);
            }
            let r = Arc::new(Node::Branch { kids: out });
            #[cfg(verus_keep_ghost)]
            proof! {
                assert forall|x: u64| has_hash(*r, x) implies has_hash(**n, x) by {
                    let a = choose|a: int| 0 <= a < o.len() && has_hash(*(#[trigger] o[a]).1, x);
                }
                assert forall|hk: u64, k: Seq<char>| lookup_opt(Some(r), level as nat, hk, k)
                    == if hk == h && k == key@ { None } else { lookup(**n, level as nat, hk, k) } by {
                    let c = chunk_s(hk, level as nat);
                    lemma_last_idx(ks, slot_is::<V>(c));
                    let j = last_idx(ks, slot_is::<V>(c));
                    if j == i as int {
                        assert(lookup(**n, level as nat, hk, k) == lookup(*child, level as nat + 1, hk, k));
                        assert(lookup_opt(gc2, level as nat + 1, hk, k)
                            == if hk == h && k == key@ { None } else { lookup(*child, level as nat + 1, hk, k) });
                    }
                    else if j >= 0 { if gone && j > i { assert(o[j - 1] == ks[j]); } else { assert(o[j] == ks[j]); } }
                }
            }
            (Some(r), true)
        }
    }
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
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        requires self.inv(),
        ensures
            match r.0 {
                Some(v) => self.view_get(key@) == Some(*v),
                None => self.view_get(key@) is None,
            },
            r.1 <= LEVELS + 1,
    ))]
    pub fn get_counted(&self, key: &str) -> (Option<&V>, u32) {
        let h = hash(key);
        match &self.root {
            None => (None, 0),
            Some(r) => get_in(&**r, h, key),
        }
    }

    /// Insert or replace `key` (path-copies at most `LEVELS + 1` nodes).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).inv(),
        ensures
            final(self).inv(),
            forall|k: Seq<char>| final(self).view_get(k) == if k == key@ { Some(v) } else { old(self).view_get(k) },
    ))]
    pub fn insert(&mut self, key: &str, v: V) {
        let h = hash(key);
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost r0 = self.root; }
        let (root, added) = match &self.root {
            None => (leaf1(h, key, v), true),
            Some(r) => ins(r, 0, h, key, v),
        };
        self.root = Some(root);
        if added {
            self.len = self.len.wrapping_add(1);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert forall|k: Seq<char>| abs(self.root, k) == if k == key@ { Some(v) } else { abs(r0, k) } by {}
        }
    }

    /// Remove `key` if present (path-copies at most `LEVELS + 1` nodes).
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[cfg_attr(verus_keep_ghost, verus_spec(
        requires old(self).inv(),
        ensures
            final(self).inv(),
            forall|k: Seq<char>| final(self).view_get(k) == if k == key@ { None } else { old(self).view_get(k) },
    ))]
    pub fn remove(&mut self, key: &str) {
        #[cfg(verus_keep_ghost)]
        proof_decl! { let ghost r0 = self.root; }
        let removed = match &self.root {
            None => false,
            Some(r) => {
                let h = hash(key);
                let (root, removed) = rem(r, 0, h, key);
                if removed {
                    self.root = root;
                }
                removed
            }
        };
        if removed {
            self.len = self.len.wrapping_sub(1);
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert forall|k: Seq<char>| abs(self.root, k) == if k == key@ { None } else { abs(r0, k) } by {}
        }
    }

    /// Every `(key, value)`, in unspecified order (tests, debugging).
    pub fn for_each(&self, mut f: impl FnMut(&str, &V)) {
        fn go<V>(n: &Node<V>, f: &mut impl FnMut(&str, &V)) {
            match n {
                Node::Leaf { items, .. } => items.iter().for_each(|(k, v)| f(k, v)),
                Node::Branch { kids } => kids.iter().for_each(|(_, k)| go(k, f)),
            }
        }
        if let Some(r) = &self.root {
            go(r, &mut f);
        }
    }
}

#[cfg(not(verus_keep_ghost))]
fn entropy() -> (u64, u64) {
    let mut rng = crate::rng::SandboxRng::from_hardware();
    (rng.next_u64(), rng.next_u64())
}

/// Verus build only: the key feeds `hash`, which the proof treats as an
/// arbitrary function (`hashf`), so its value is irrelevant to the proof and
/// the root need not pull in the HAL entropy source.
#[cfg(verus_keep_ghost)]
fn entropy() -> (u64, u64) {
    (0, 1)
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
    let (k1, new0) = entropy();
    let new0 = new0 | 1;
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

/// Keyed SipHash-1-3 of `s`. Verus treats it as an arbitrary deterministic
/// function (`hashf`): the index is correct for any hash, collisions included.
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == hashf(s@),
))]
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
