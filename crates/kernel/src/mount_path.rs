//! Mount-namespace path algebra (P1.2), re-exported by `mounts`. This is the
//! composition step between a namespace path and the tenant `CowVfs` walk:
//! `MountTable::resolve` picks the covering mount with [`is_under_bytes`] and
//! rewrites `path` to `source + strip(path, target)` (`mounts::join_under`).
//!
//! Verus (`crates/kernel/verus/mount_path.rs`, together with the production
//! `pathwalk` specs) proves for paths of ANY length:
//! - [`is_under_bytes`] is exactly "`prefix` is a component prefix of `path`";
//! - [`is_normalized_bytes`] accepts exactly `pathwalk::contained` paths
//!   (`/` or canonical: no empty, `.` or `..` component);
//! - `lemma_resolve_contained`: for a normalized namespace path under a
//!   normalized mount target, the backing path `join(source, rest)` is again
//!   normalized and a component descendant of the mount's `source`.
//!
//! With the walk proof (`pathwalk`: every walk result is `contained`, i.e.
//! never above the tenant root) this closes the chain namespace path ->
//! covering mount -> backing path -> tenant `CowVfs`: no mount-table lookup
//! can produce a backing path outside the mount's source or with a `..`
//! that the backing walk would follow upward, and the backing store is the
//! tenant's own `CowVfs` object.

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
use crate::pathwalk::{canon, contained, dot_at};

#[cfg(verus_keep_ghost)]
verus! {

pub open spec fn is_root(s: Seq<u8>) -> bool {
    s.len() == 1 && s[0] == 0x2f
}

/// `prefix` is a component prefix of `path`.
pub open spec fn under_spec(path: Seq<u8>, prefix: Seq<u8>) -> bool {
    if is_root(prefix) {
        path.len() > 0 && path[0] == 0x2f
    } else {
        path.len() >= prefix.len() && path.subrange(0, prefix.len() as int) =~= prefix
            && (path.len() == prefix.len() || path[prefix.len() as int] == 0x2f)
    }
}

/// `mounts::strip`: what is left of `path` below mount target `t`.
pub open spec fn rest_spec(path: Seq<u8>, t: Seq<u8>) -> Seq<u8> {
    if is_root(t) {
        if is_root(path) { Seq::empty() } else { path }
    } else {
        path.subrange(t.len() as int, path.len() as int)
    }
}

/// `mounts::join_under`.
pub open spec fn join_spec(base: Seq<u8>, rest: Seq<u8>) -> Seq<u8> {
    if rest.len() == 0 { base } else if is_root(base) { rest } else { base + rest }
}

/// A canonical path's tail starting at one of its `/` is canonical.
pub proof fn lemma_suffix(s: Seq<u8>, m: int)
    requires canon(s), 0 <= m < s.len(), s[m] == 0x2f,
    ensures canon(s.subrange(m, s.len() as int)),
{
    let t = s.subrange(m, s.len() as int);
    assert forall|i: int| 0 <= i < t.len() - 1 && #[trigger] t[i] == 0x2f
        implies t[i + 1] != 0x2f && !dot_at(t, i + 1) by {
        assert(s[m + i] == 0x2f);
        assert(!dot_at(s, m + i + 1));
        if m + i + 2 < s.len() { assert(t[i + 2] == s[m + i + 2]); }
        if m + i + 3 < s.len() { assert(t[i + 3] == s[m + i + 3]); }
    }
}

/// Two non-empty canonical paths concatenate to a canonical path.
pub proof fn lemma_concat(a: Seq<u8>, b: Seq<u8>)
    requires canon(a), canon(b), a.len() > 0, b.len() > 0,
    ensures canon(a + b),
{
    let t = a + b;
    let n = a.len() as int;
    assert(t[n] == 0x2f);
    assert forall|i: int| 0 <= i < t.len() - 1 && #[trigger] t[i] == 0x2f
        implies t[i + 1] != 0x2f && !dot_at(t, i + 1) by {
        if i < n - 1 {
            assert(a[i] == 0x2f);
            assert(!dot_at(a, i + 1));
            assert(t[i + 1] == a[i + 1]);
            if i + 2 < n { assert(t[i + 2] == a[i + 2]); }
            if i + 2 == n { assert(t[i + 2] == 0x2f); }
            if i + 3 == n { assert(t[i + 3] == 0x2f); }
            if i + 3 < n { assert(t[i + 3] == a[i + 3]); }
        } else if i == n - 1 {
            assert(a[n - 1] != 0x2f);
        } else {
            assert(b[i - n] == 0x2f);
            assert(!dot_at(b, i - n + 1));
            assert(t[i + 1] == b[i - n + 1]);
            if i - n + 2 < b.len() { assert(t[i + 2] == b[i - n + 2]); }
            if i - n + 3 < b.len() { assert(t[i + 3] == b[i - n + 3]); }
        }
    }
}

/// Mount resolution stays contained: a normalized namespace path under a
/// normalized target maps to a normalized backing path under `src`.
pub proof fn lemma_resolve_contained(path: Seq<u8>, t: Seq<u8>, src: Seq<u8>)
    requires contained(path), contained(t), contained(src), under_spec(path, t),
    ensures
        contained(join_spec(src, rest_spec(path, t))),
        under_spec(join_spec(src, rest_spec(path, t)), src),
{
    let rest = rest_spec(path, t);
    if !is_root(t) && path.len() > t.len() {
        lemma_suffix(path, t.len() as int);
    }
    if rest.len() > 0 {
        assert(rest[0] == 0x2f);
        assert(canon(rest));
        if !is_root(src) {
            lemma_concat(src, rest);
            let j = src + rest;
            assert(j.subrange(0, src.len() as int) =~= src);
            assert(j[src.len() as int] == 0x2f);
        }
    } else {
        if !is_root(src) {
            assert(src.subrange(0, src.len() as int) =~= src);
        }
    }
}

/// `mounts::pivot_remap(p, nr, po)`.
pub open spec fn pivot_spec(p: Seq<u8>, nr: Seq<u8>, po: Seq<u8>) -> Seq<u8> {
    if under_spec(p, nr) {
        let r = rest_spec(p, nr);
        if r.len() == 0 { seq![0x2fu8] } else { r }
    } else {
        let pr0 = rest_spec(po, nr);
        let pr = if pr0.len() == 0 { seq![0x2fu8] } else { pr0 };
        join_spec(pr, rest_spec(p, seq![0x2fu8]))
    }
}

/// A non-empty rest of a contained path under a contained prefix is contained.
pub proof fn lemma_rest_contained(p: Seq<u8>, t: Seq<u8>)
    requires contained(p), contained(t), under_spec(p, t), rest_spec(p, t).len() > 0,
    ensures contained(rest_spec(p, t)),
{
    if !is_root(t) {
        lemma_suffix(p, t.len() as int);
    } else {
        assert(!is_root(p));
    }
}

/// `pivot_root` never produces an uncontained mount target, so the
/// `NormPath` check in `MountTable::pivot_root` never fails spuriously.
pub proof fn lemma_pivot_contained(p: Seq<u8>, nr: Seq<u8>, po: Seq<u8>)
    requires contained(p), contained(nr), contained(po), under_spec(po, nr),
    ensures contained(pivot_spec(p, nr, po)),
{
    assert(contained(seq![0x2fu8]));
    if under_spec(p, nr) {
        if rest_spec(p, nr).len() > 0 { lemma_rest_contained(p, nr); }
    } else {
        let pr0 = rest_spec(po, nr);
        let pr = if pr0.len() == 0 { seq![0x2fu8] } else { pr0 };
        if pr0.len() > 0 { lemma_rest_contained(po, nr); }
        assert(under_spec(p, seq![0x2fu8]));
        lemma_resolve_contained(p, seq![0x2fu8], pr);
    }
}

} // verus!

/// Is `prefix` a component prefix of `path` (both normalized)?
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == under_spec(path@, prefix@),
))]
pub fn is_under_bytes(path: &[u8], prefix: &[u8]) -> bool {
    if prefix.len() == 1 && prefix[0] == b'/' {
        return path.len() > 0 && path[0] == b'/';
    }
    if path.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= prefix.len(), prefix.len() <= path.len(),
            forall|k: int| 0 <= k < i ==> path@[k] == prefix@[k],
        decreases prefix.len() - i,
    ))]
    while i < prefix.len() {
        if path[i] != prefix[i] {
            #[cfg(verus_keep_ghost)]
            proof! { assert(path@.subrange(0, prefix.len() as int)[i as int] != prefix@[i as int]); }
            return false;
        }
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! { assert(path@.subrange(0, prefix.len() as int) =~= prefix@); }
    path.len() == prefix.len() || path[prefix.len()] == b'/'
}

/// Is `p` a normalized absolute path (`/`, or no empty, `.` or `..`
/// component and no trailing `/`)?
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == contained(p@),
))]
pub fn is_normalized_bytes(p: &[u8]) -> bool {
    if p.len() == 1 && p[0] == b'/' {
        return true;
    }
    if p.len() == 0 || p[0] != b'/' || p[p.len() - 1] == b'/' {
        return false;
    }
    // Every `/` must be followed by a component that is non-empty and not
    // `.`/`..`.
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= p.len(), p.len() >= 2, p@[0] == 0x2f, p@[p.len() - 1] != 0x2f,
            forall|k: int| 0 <= k < i && k < p.len() - 1 && #[trigger] p@[k] == 0x2f
                ==> p@[k + 1] != 0x2f && !dot_at(p@, k + 1),
        decreases p.len() - i,
    ))]
    while i < p.len() {
        if p[i] == b'/' && i + 1 < p.len() {
            let j = i + 1;
            if p[j] == b'/' {
                return false;
            }
            if p[j] == b'.'
                && (j + 1 == p.len()
                    || p[j + 1] == b'/'
                    || (p[j + 1] == b'.' && (j + 2 == p.len() || p[j + 2] == b'/')))
            {
                #[cfg(verus_keep_ghost)]
                proof! { assert(dot_at(p@, j as int)); }
                return false;
            }
        }
        i += 1;
    }
    true
}

/// Start of `mounts::strip(path, prefix)` inside `path`: the namespace path
/// below mount target `prefix` is `path[r..]`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires under_spec(path@, prefix@),
    ensures r <= path.len(), path@.subrange(r as int, path.len() as int) == rest_spec(path@, prefix@),
))]
pub fn strip_at(path: &[u8], prefix: &[u8]) -> usize {
    if prefix.len() == 1 && prefix[0] == b'/' {
        if path.len() == 1 && path[0] == b'/' {
            #[cfg(verus_keep_ghost)]
            proof! { assert(path@.subrange(1, 1) =~= Seq::<u8>::empty()); }
            return path.len();
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(path@.subrange(0, path.len() as int) =~= path@);
            if is_root(path@) { assert(path.len() == 1 && path[0] == 0x2f); }
        }
        return 0;
    }
    #[cfg(verus_keep_ghost)]
    proof! { if is_root(prefix@) { assert(prefix.len() == 1 && prefix[0] == 0x2f); } }
    prefix.len()
}

/// How `mounts::join_under(base, rest)` builds its result.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Join {
    /// `base` alone (`rest` is empty).
    Base,
    /// `rest` alone (`base` is `/`).
    Rest,
    /// `base` followed by `rest`.
    Concat,
}

#[cfg(verus_keep_ghost)]
verus! {
pub open spec fn join_of(k: Join, base: Seq<u8>, rest: Seq<u8>) -> Seq<u8> {
    match k {
        Join::Base => base,
        Join::Rest => rest,
        Join::Concat => base + rest,
    }
}
} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(k =>
    ensures join_of(k, base@, rest@) == join_spec(base@, rest@),
))]
pub fn join_kind(base: &[u8], rest: &[u8]) -> Join {
    if rest.len() == 0 {
        return Join::Base;
    }
    if base.len() == 1 && base[0] == b'/' {
        return Join::Rest;
    }
    #[cfg(verus_keep_ghost)]
    proof! { if is_root(base@) { assert(base.len() == 1 && base[0] == 0x2f); } }
    Join::Concat
}

// ---------------------------------------------------------------------------
// Mount-table invariant by type: every mount `target` and `source` is a
// `NormPath`, whose Verus type invariant is `pathwalk::contained` of its
// bytes (normalized absolute path: no empty, `.` or `..` component, so the
// backing walk can never climb above the tenant root through it). The field
// is private to this module and every constructor here is verified, so ANY
// `Vec<Mount>` (any sequence of mount/umount/move/pivot/rbind/clone-ns steps,
// whatever `Vec` reshuffling they do) satisfies
// `forall i. contained(ms[i].target) && contained(ms[i].source)`;
// `all_contained` states that Seq-level fact over a slice.
//
// Trusted base (std, not Verus): `String::as_bytes` returns the string's
// bytes (`bytes_of`), `String::clone` copies them (`impl Clone`), and the
// literal `"/"` is the byte `/` (`root_string`).
// ---------------------------------------------------------------------------

extern crate alloc;
use alloc::string::String;

#[cfg(verus_keep_ghost)]
verus! {

/// The bytes of a `String` (UTF-8 encoding).
pub uninterp spec fn sb(s: String) -> Seq<u8>;

} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@ == sb(*s)))]
fn bytes_of(s: &String) -> &[u8] {
    s.as_bytes()
}

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures sb(r) == seq![0x2fu8]))]
fn root_string() -> String {
    String::from("/")
}

/// A normalized absolute path (`pathwalk::contained`), by type invariant.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, PartialEq, Eq)]
pub struct NormPath {
    s: String,
}

#[cfg(verus_keep_ghost)]
verus! {
impl NormPath {
    pub closed spec fn bytes(self) -> Seq<u8> { sb(self.s) }

    #[verifier::type_invariant]
    spec fn inv(self) -> bool { contained(sb(self.s)) }
}
} // verus!

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl NormPath {
    /// `s` if it is normalized; `None` otherwise (callers return `EINVAL`).
    #[cfg_attr(verus_keep_ghost, verus_spec(r =>
        ensures
            r is Some == contained(sb(s)),
            r matches Some(p) ==> p.bytes() == sb(s),
    ))]
    pub fn new(s: String) -> Option<NormPath> {
        if is_normalized_bytes(bytes_of(&s)) {
            Some(NormPath { s })
        } else {
            None
        }
    }

    /// `/`.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.bytes() == seq![0x2fu8]))]
    pub fn root() -> NormPath {
        let s = root_string();
        #[cfg(verus_keep_ghost)]
        proof! { assert(contained(seq![0x2fu8])); }
        NormPath { s }
    }

    /// The path's bytes, `contained` by the type invariant.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@ == self.bytes(), contained(r@)))]
    pub fn as_bytes(&self) -> &[u8] {
        #[cfg(verus_keep_ghost)]
        proof! { use_type_invariant(self); }
        bytes_of(&self.s)
    }
}

/// Seq view of a mount table's paths: every element is `contained`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(
    ensures forall|i: int| 0 <= i < v.len() ==> #[trigger] contained(v@[i].bytes()),
))]
pub fn all_contained(v: &[NormPath]) {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= v.len(), forall|k: int| 0 <= k < i ==> #[trigger] contained(v@[k].bytes()),
        decreases v.len() - i,
    ))]
    while i < v.len() {
        let _ = v[i].as_bytes();
        i += 1;
    }
}

impl NormPath {
    pub fn as_str(&self) -> &str {
        &self.s
    }
}

/// Trusted: `String::clone` copies the bytes, so the copy is `contained`.
impl Clone for NormPath {
    fn clone(&self) -> Self {
        NormPath { s: self.s.clone() }
    }
}

impl core::ops::Deref for NormPath {
    type Target = str;
    fn deref(&self) -> &str {
        &self.s
    }
}

impl core::fmt::Display for NormPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.s)
    }
}

impl PartialEq<str> for NormPath {
    fn eq(&self, o: &str) -> bool {
        self.s == o
    }
}

impl PartialEq<&str> for NormPath {
    fn eq(&self, o: &&str) -> bool {
        self.s == *o
    }
}

impl PartialEq<String> for NormPath {
    fn eq(&self, o: &String) -> bool {
        &self.s == o
    }
}
