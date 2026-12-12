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
use crate::pathwalk::{
    Ans, Pre, WCfg, WRes, WSt, canon, comp, contained, dot_at, init_err, lemma_comp_props,
    lemma_push, lemma_step_contained, pre, run, trans,
};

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
        r == path.len() || path@[r as int] == 0x2f,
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
// Unbounded containment of `MountTable::resolve_with`, composed with the walk.
//
// `resolve_plan` is the whole decision `resolve_with` makes once a mount is
// selected: it re-checks (for ANY length) that the namespace path, the mount
// target and the effective source (a live `NormPath` or a renamed directory's
// current name) are normalized and that the path is under the target, and
// returns where the rest starts and how to join it. Its ensures give a
// normalized backing path under the source, so containment no longer
// depends on `covering` picking a covering mount nor on the rename map.
//
// `lemma_walk_lookup_in_root` is the induction over a walk: from a
// contained cwd, every lookup `pathwalk::walk` issues (after any number of
// `.`, `..`, absolute or relative symlinks) is a contained namespace path,
// and resolving it through ANY mount covering it whose source lies under
// the tenant root `root` gives a contained backing path under `root`. The
// final walk result goes through the same `lemma_resolve_in_root`.
// ---------------------------------------------------------------------------

#[cfg(verus_keep_ghost)]
verus! {

/// Backing path of namespace path `p` through a mount `t -> s`.
pub open spec fn backing_spec(p: Seq<u8>, t: Seq<u8>, s: Seq<u8>) -> Seq<u8> {
    join_spec(s, rest_spec(p, t))
}

/// Component-prefix order is transitive on contained paths.
pub proof fn lemma_under_trans(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>)
    requires contained(a), contained(b), contained(c), under_spec(a, b), under_spec(b, c),
    ensures under_spec(a, c),
{
    if !is_root(c) {
        if is_root(b) {
            assert(c.len() >= 2) by { if c.len() == 1 { assert(c[0] == 0x2f); } }
            assert(false);
        }
        assert(a.subrange(0, b.len() as int) =~= b);
        assert(b.subrange(0, c.len() as int) =~= c);
        assert forall|k: int| 0 <= k < c.len() implies a[k] == c[k] by {
            assert(a.subrange(0, b.len() as int)[k] == a[k]);
            assert(b.subrange(0, c.len() as int)[k] == b[k]);
        }
        assert(a.subrange(0, c.len() as int) =~= c);
        if a.len() > c.len() {
            if b.len() == c.len() {
                assert(a[b.len() as int] == 0x2f);
            } else {
                assert(a.subrange(0, b.len() as int)[c.len() as int] == a[c.len() as int]);
                assert(b[c.len() as int] == 0x2f);
            }
        }
    } else {
        assert(a.len() > 0 && a[0] == 0x2f);
    }
}

/// One resolution step stays inside the tenant root.
pub proof fn lemma_resolve_in_root(p: Seq<u8>, t: Seq<u8>, s: Seq<u8>, root: Seq<u8>)
    requires
        contained(p), contained(t), contained(s), contained(root),
        under_spec(p, t), under_spec(s, root),
    ensures
        contained(backing_spec(p, t, s)),
        under_spec(backing_spec(p, t, s), s),
        under_spec(backing_spec(p, t, s), root),
{
    lemma_resolve_contained(p, t, s);
    lemma_under_trans(backing_spec(p, t, s), s, root);
}

/// Every lookup the walk issues from a canonical prefix is contained.
pub proof fn lemma_query_contained(a: WSt, cfg: WCfg, p: Seq<u8>)
    requires canon(a.cur), pre(a, cfg) == Pre::Ask(p),
    ensures contained(p),
{
    lemma_comp_props(a);
    let c = comp(a);
    assert(!(c.len() == 1 && c[0] == 0x2e)) by { if c.len() == 1 && c[0] == 0x2e { assert(c =~= seq![0x2eu8]); } }
    assert(!(c.len() == 2 && c[0] == 0x2e && c[1] == 0x2e)) by {
        if c.len() == 2 && c[0] == 0x2e && c[1] == 0x2e { assert(c =~= seq![0x2eu8, 0x2eu8]); }
    }
    lemma_push(a.cur, c);
    assert(p == a.cur.push(0x2f) + c);
    assert(p.len() > 0);
}

/// Induction over a walk run: every state's prefix is canonical.
pub proof fn lemma_run_canon(
    cwd: Seq<u8>, raw: Seq<u8>, cfg: WCfg, tr: Seq<WSt>, qs: Seq<Option<(Seq<u8>, Ans)>>, rv: WRes, i: int,
)
    requires
        run(cwd, raw, cfg, tr, qs, rv), init_err(cwd, raw, cfg) is None, contained(cwd),
        0 <= i < tr.len(),
    ensures canon(tr[i].cur),
    decreases i,
{
    if i == 0 {
        if raw[0] != 0x2f && !(cwd =~= seq![0x2fu8]) {
            assert(!(cwd.len() == 1 && cwd[0] == 0x2f)) by {
                if cwd.len() == 1 && cwd[0] == 0x2f { assert(cwd =~= seq![0x2fu8]); }
            }
        }
    } else {
        lemma_run_canon(cwd, raw, cfg, tr, qs, rv, i - 1);
        let j = i - 1;
        assert(trans(tr[j], cfg, qs[j], tr[j + 1]));
        assert(j + 1 == i);
        lemma_step_contained(tr[i - 1], cfg, qs[i - 1], tr[i]);
    }
}

/// Unbounded walk + mount containment: for ANY run of the walk machine
/// (any path length, any number of `..` and symlink expansions, any lookup
/// answers), the namespace path of EVERY lookup it issues is contained, and
/// resolving it through any mount `t -> s` that covers it, with `s` under
/// the tenant root, yields a contained backing path under that root.
pub proof fn lemma_walk_lookup_in_root(
    cwd: Seq<u8>, raw: Seq<u8>, cfg: WCfg, tr: Seq<WSt>, qs: Seq<Option<(Seq<u8>, Ans)>>, rv: WRes,
    i: int, p: Seq<u8>, t: Seq<u8>, s: Seq<u8>, root: Seq<u8>,
)
    requires
        run(cwd, raw, cfg, tr, qs, rv), init_err(cwd, raw, cfg) is None, contained(cwd),
        0 <= i < tr.len(), pre(tr[i], cfg) == Pre::Ask(p),
        contained(t), contained(s), contained(root), under_spec(s, root), under_spec(p, t),
    ensures
        contained(p),
        contained(backing_spec(p, t, s)),
        under_spec(backing_spec(p, t, s), root),
{
    lemma_run_canon(cwd, raw, cfg, tr, qs, rv, i);
    lemma_query_contained(tr[i], cfg, p);
    lemma_resolve_in_root(p, t, s, root);
}

} // verus!

/// The decision `MountTable::resolve_with` makes for the selected mount:
/// `None` unless `path`, `target` and `source` are normalized and `path` is
/// under `target`; otherwise `(off, k)` such that the backing path is
/// `join(k, source, path[off..])`, which is normalized and under `source`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Some == (contained(path@) && contained(target@) && contained(source@)
            && under_spec(path@, target@)),
        r matches Some((off, k)) ==> off <= path.len()
            && (off == path.len() || path@[off as int] == 0x2f)
            && join_of(k, source@, path@.subrange(off as int, path.len() as int))
                == backing_spec(path@, target@, source@)
            && contained(backing_spec(path@, target@, source@))
            && under_spec(backing_spec(path@, target@, source@), source@),
))]
pub fn resolve_plan(path: &[u8], target: &[u8], source: &[u8]) -> Option<(usize, Join)> {
    if !is_normalized_bytes(path)
        || !is_normalized_bytes(target)
        || !is_normalized_bytes(source)
        || !is_under_bytes(path, target)
    {
        return None;
    }
    let off = strip_at(path, target);
    #[cfg(verus_keep_ghost)]
    proof! {
        lemma_resolve_contained(path@, target@, source@);
        assert(path@.subrange(off as int, path.len() as int).len() == path.len() - off);
    }
    let k = if off == path.len() {
        Join::Base
    } else if source.len() == 1 && source[0] == b'/' {
        Join::Rest
    } else {
        #[cfg(verus_keep_ghost)]
        proof! { if is_root(source@) { assert(source.len() == 1 && source[0] == 0x2f); } }
        Join::Concat
    };
    Some((off, k))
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

// ---------------------------------------------------------------------------
// Unbounded `covering`, String join and private-store filter of
// `MountTable::resolve_with` (formerly Kani-bounded glue).
//
// - [`covering`]: over a table of ANY size, the chosen index covers `path`
//   whenever some mount does, its target is the longest covering one, and
//   no later mount covers with an equally long target (last-mounted wins).
// - [`resolve_backing`]: builds the backing `String` itself; its bytes are
//   exactly `backing_spec` (normalized, under the effective source), and a
//   non-tmpfs mount never yields a path under the private tmpfs store.
//
// Trusted base (std, not Verus): `str::as_bytes`, `String::from(&str)`,
// `String::push_str`, and tail-slicing a `str` at a byte offset that is a
// `/` or the end (an ASCII byte, hence a char boundary).
// ---------------------------------------------------------------------------

#[cfg(verus_keep_ghost)]
verus! {

/// The bytes of a `str`.
pub uninterp spec fn strb(s: &str) -> Seq<u8>;

/// `mounts::PRIVATE_ROOT` (`/.rk-mnt`).
pub open spec fn private_spec() -> Seq<u8> {
    seq![0x2fu8, 0x2e, 0x72, 0x6b, 0x2d, 0x6d, 0x6e, 0x74]
}

} // verus!

/// Backing root of private tmpfs stores (`mounts::PRIVATE_ROOT`).
pub const PRIVATE_ROOT: &str = "/.rk-mnt";

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@ == strb(s)))]
fn str_bytes(s: &str) -> &[u8] {
    s.as_bytes()
}

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires off <= strb(s).len(), off == strb(s).len() || strb(s)[off as int] == 0x2f,
    ensures strb(r) == strb(s).subrange(off as int, strb(s).len() as int)))]
fn str_tail(s: &str, off: usize) -> &str {
    &s[off..]
}

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures sb(r) == strb(s)))]
fn string_from(s: &str) -> String {
    String::from(s)
}

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures sb(r) == sb(a) + strb(b)))]
fn string_concat(a: String, b: &str) -> String {
    let mut a = a;
    a.push_str(b);
    a
}

#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
#[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r@ == private_spec()))]
fn private_bytes() -> &'static [u8] {
    PRIVATE_ROOT.as_bytes()
}

/// A mount-table entry: anything with a normalized target.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub trait HasTarget {
    #[cfg(verus_keep_ghost)]
    verus! {
    /// The entry's target.
    uninterp spec fn tgt(&self) -> NormPath;
    }

    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures *r == self.tgt()))]
    fn target(&self) -> &NormPath;
}

/// Index of the mount covering `path`: the last-mounted one on the longest
/// covering target (0 if none covers; `resolve_backing` then refuses).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires ms.len() > 0,
    ensures
        r < ms.len(),
        r != 0 ==> under_spec(path@, ms@[r as int].tgt().bytes()),
        (exists|j: int| 0 <= j < ms.len() && under_spec(path@, #[trigger] ms@[j].tgt().bytes()))
            ==> under_spec(path@, ms@[r as int].tgt().bytes()),
        forall|j: int| 0 <= j < ms.len() && under_spec(path@, #[trigger] ms@[j].tgt().bytes())
            ==> ms@[j].tgt().bytes().len() <= ms@[r as int].tgt().bytes().len(),
        forall|j: int| r < j < ms.len() && under_spec(path@, #[trigger] ms@[j].tgt().bytes())
            ==> ms@[j].tgt().bytes().len() < ms@[r as int].tgt().bytes().len(),
))]
pub fn covering<M: HasTarget>(path: &[u8], ms: &[M]) -> usize {
    let mut best = 0usize;
    let mut best_len = 0usize;
    let mut found = false;
    let mut i = 0usize;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            i <= ms.len(), best < ms.len(),
            found ==> under_spec(path@, ms@[best as int].tgt().bytes())
                && best_len == ms@[best as int].tgt().bytes().len() && best < i,
            !found ==> best == 0 && best_len == 0,
            forall|j: int| 0 <= j < i && under_spec(path@, #[trigger] ms@[j].tgt().bytes())
                ==> found && ms@[j].tgt().bytes().len() <= best_len,
            forall|j: int| best < j < i && under_spec(path@, #[trigger] ms@[j].tgt().bytes())
                ==> ms@[j].tgt().bytes().len() < best_len,
        decreases ms.len() - i,
    ))]
    while i < ms.len() {
        let t = ms[i].target().as_bytes();
        if is_under_bytes(path, t) && t.len() >= best_len {
            best = i;
            best_len = t.len();
            found = true;
        }
        i += 1;
    }
    best // Index zero is the no-cover fallback.
}

/// The backing path `resolve_with` returns for namespace `path` through a
/// mount `target -> source`: `None` unless `resolve_plan` accepts and, for
/// a non-tmpfs mount, the result is outside the private store.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r is Some == (contained(strb(path)) && contained(target.bytes()) && contained(strb(source))
            && under_spec(strb(path), target.bytes())
            && (tmpfs || !under_spec(backing_spec(strb(path), target.bytes(), strb(source)),
                private_spec()))),
        r matches Some(b) ==> sb(b) == backing_spec(strb(path), target.bytes(), strb(source))
            && contained(sb(b)) && under_spec(sb(b), strb(source))
            && (tmpfs || !under_spec(sb(b), private_spec())),
))]
pub fn resolve_backing(path: &str, target: &NormPath, source: &str, tmpfs: bool) -> Option<String> {
    let pb = str_bytes(path);
    let sbs = str_bytes(source);
    let Some((off, k)) = resolve_plan(pb, target.as_bytes(), sbs) else {
        return None;
    };
    let rest = str_tail(path, off);
    let backing = match k {
        Join::Base => string_from(source),
        Join::Rest => string_from(rest),
        Join::Concat => string_concat(string_from(source), rest),
    };
    if !tmpfs && is_under_bytes(bytes_of(&backing), private_bytes()) {
        return None;
    }
    Some(backing)
}
