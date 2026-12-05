//! Linux-exact component-by-component path walk with symlink following,
//! contained in the tenant root (P1.1).
//!
//! `walk` is the production resolver behind `CowVfs`: it replaces lexical
//! `..` folding, so `/file/..` is ENOTDIR and `/missing/../x` is ENOENT as on
//! Linux, and it follows symlinks (absolute targets restart at the tenant's
//! namespace root `/`, exactly like a chroot), with `ELOOP` after
//! [`MAXSYMLINKS`] expansions and ENAMETOOLONG when an expansion outgrows
//! `PATH_MAX`.
//!
//! The walk is allocation-free over caller buffers and generic over the
//! lookup, so Kani proves containment for every filesystem state (the
//! harness drives `lookup` with arbitrary answers and hostile link targets).

/// Linux `MAXSYMLINKS`: link expansions per lookup before `ELOOP`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const MAXSYMLINKS: u32 = 40;
/// Linux `NAME_MAX`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const NAME_MAX: usize = 255;
/// Linux `PATH_MAX` (including the NUL).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const PATH_MAX: usize = 4096;

/// What a canonical absolute path names, as seen by the walk.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node<'a> {
    Missing,
    Dir,
    /// Regular file, socket or any other non-directory, non-link inode.
    Other,
    /// A symbolic link and its target bytes.
    Symlink(&'a [u8]),
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkError {
    /// ENOENT: empty path, empty link target, or a missing non-final component.
    NotFound,
    /// ENOTDIR: a non-directory used as a directory (`/file/x`, `/file/..`,
    /// `/file/`).
    NotDir,
    /// ENAMETOOLONG: a component over `NAME_MAX` or an expansion over `PATH_MAX`.
    NameTooLong,
    /// ELOOP: more than `max_links` link expansions.
    Loop,
    /// EINVAL: NUL byte in the path (cannot come from a C string).
    Invalid,
}

/// Result of a successful walk.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Walked {
    /// Length of the canonical absolute path written to `out`.
    pub len: usize,
    /// The final component was missing (create-capable callers may create it).
    pub missing: bool,
    /// The final component was a symlink left unfollowed (`follow_last` false).
    pub link: bool,
    /// The path ended in `/` (the final name must be a directory to exist).
    pub trailing_slash: bool,
}

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// `s[j..]` starts with a `.` or `..` component.
pub open spec fn dot_at(s: Seq<u8>, j: int) -> bool {
    0 <= j < s.len() && s[j] == 0x2e && (j + 1 == s.len() || s[j + 1] == 0x2f
        || (s[j + 1] == 0x2e && (j + 2 == s.len() || s[j + 2] == 0x2f)))
}

/// Canonical absolute path below the tenant root (`mounts::is_normalized_bytes`
/// without the `/` case): empty (the root itself, as a prefix) or `/c1/c2..`
/// with every component non-empty and not `.` / `..`. Such a path can never
/// name anything above the tenant root `/`.
pub open spec fn canon(s: Seq<u8>) -> bool {
    s.len() == 0 || (s[0] == 0x2f && s[s.len() - 1] != 0x2f && forall|i: int|
        0 <= i < s.len() - 1 && #[trigger] s[i] == 0x2f ==> s[i + 1] != 0x2f && !dot_at(s, i + 1))
}

/// The walk's result: `/` or a non-empty canonical path.
pub open spec fn contained(s: Seq<u8>) -> bool {
    (s.len() == 1 && s[0] == 0x2f) || (s.len() > 0 && canon(s))
}

/// Cutting a canonical path just before one of its `/` keeps it canonical
/// (`..` pops a component).
pub proof fn lemma_cut(s: Seq<u8>, m: int)
    requires canon(s), 0 <= m < s.len(), s[m] == 0x2f,
    ensures canon(s.subrange(0, m)),
{
    let t = s.subrange(0, m);
    if m > 0 {
        assert(s[m - 1] != 0x2f) by {
            if s[m - 1] == 0x2f { assert(s[m - 1 + 1] != 0x2f); }
        }
        assert forall|i: int| 0 <= i < t.len() - 1 && #[trigger] t[i] == 0x2f
            implies t[i + 1] != 0x2f && !dot_at(t, i + 1) by {
            assert(s[i] == 0x2f);
            assert(!dot_at(s, i + 1));
        }
    }
}

/// Appending `/c` for a non-empty `c` without `/` that is not `.`/`..`
/// keeps a path canonical.
pub proof fn lemma_push(s: Seq<u8>, c: Seq<u8>)
    requires
        canon(s),
        c.len() > 0,
        forall|k: int| 0 <= k < c.len() ==> #[trigger] c[k] != 0x2f,
        !(c.len() == 1 && c[0] == 0x2e),
        !(c.len() == 2 && c[0] == 0x2e && c[1] == 0x2e),
    ensures canon(s.push(0x2f) + c),
{
    let t = s.push(0x2f) + c;
    let n = s.len() as int;
    assert(t[n] == 0x2f);
    assert forall|i: int| 0 <= i < t.len() - 1 && #[trigger] t[i] == 0x2f
        implies t[i + 1] != 0x2f && !dot_at(t, i + 1) by {
        if i < n {
            assert(s[i] == 0x2f);
            if i < n - 1 {
                assert(!dot_at(s, i + 1));
                assert(t[i + 1] == s[i + 1]);
                if i + 2 < n { assert(t[i + 2] == s[i + 2]); }
                if i + 3 <= n && i + 2 < t.len() { }
            } else {
                assert(s[n - 1] != 0x2f);
            }
        } else if i == n {
            assert(t[n + 1] == c[0]);
            if c.len() >= 2 { assert(t[n + 2] == c[1]); }
            if c.len() >= 3 { assert(t[n + 3] == c[2]); }
        } else {
            assert(t[i] == c[i - n - 1]);
        }
    }
}

// ---------------------------------------------------------------------------
// Functional specification of the walk (Linux `link_path_walk` semantics).
//
// The walk is a deterministic state machine over (resolved prefix `cur`,
// unwalked remainder `rem`, link count, flags). `pre` decides what the next
// component does without asking the filesystem (end, `.`, `..`, overlong
// names); `post` applies the filesystem's answer for an ordinary component.
// `walk_in` is proved to produce exactly a run of this machine: the queries
// it makes are the machine's queries and its result is the machine's
// result, for EVERY sequence of lookup answers (any filesystem, even an
// inconsistent one).
// ---------------------------------------------------------------------------

/// A lookup answer as the spec sees it.
pub enum Ans {
    Dir,
    Missing,
    Other,
    Sym(Seq<u8>),
}

pub open spec fn ans_of(n: Node) -> Ans {
    match n {
        Node::Dir => Ans::Dir,
        Node::Missing => Ans::Missing,
        Node::Other => Ans::Other,
        Node::Symlink(t) => Ans::Sym(t@),
    }
}

/// Machine state: resolved canonical prefix (empty = root), remainder,
/// expansions so far, final-component flags.
pub struct WSt {
    pub cur: Seq<u8>,
    pub rem: Seq<u8>,
    pub links: nat,
    pub missing: bool,
    pub link: bool,
}

/// Walk parameters: `follow_last`, `max_links`, buffer capacities.
pub struct WCfg {
    pub follow: bool,
    pub max_links: nat,
    pub out_cap: nat,
    pub scr_cap: nat,
}

/// First index `>= i` that is not `/` (or the length): skips slash runs.
pub open spec fn nslash(r: Seq<u8>, i: int) -> int
    decreases r.len() - i,
{
    if 0 <= i < r.len() && r[i] == 0x2f { nslash(r, i + 1) } else { i }
}

/// First index `>= i` that is `/` (or the length): end of a component.
pub open spec fn nend(r: Seq<u8>, i: int) -> int
    decreases r.len() - i,
{
    if 0 <= i < r.len() && r[i] != 0x2f { nend(r, i + 1) } else { i }
}

/// Index of the last `/` in `s[..k]`, or 0: `..` keeps `s[..ls(s, len)]`.
pub open spec fn ls(s: Seq<u8>, k: int) -> int
    decreases k,
{
    if k <= 0 { 0 } else if s[k - 1] == 0x2f { k - 1 } else { ls(s, k - 1) }
}

pub open spec fn has_nul_spec(b: Seq<u8>) -> bool {
    exists|k: int| 0 <= k < b.len() && b[k] == 0
}

pub enum Pre {
    /// Only slashes remain: the walk is finished.
    Done,
    Fail(WalkError),
    /// `.` or `..`: the next state, no lookup.
    Next(WSt),
    /// An ordinary component: look up this canonical path.
    Ask(Seq<u8>),
}

/// Component bounds of the next step: start `s`, end `e`.
pub open spec fn cs(st: WSt) -> int { nslash(st.rem, 0) }
pub open spec fn ce(st: WSt) -> int { nend(st.rem, cs(st)) }
pub open spec fn comp(st: WSt) -> Seq<u8> { st.rem.subrange(cs(st), ce(st)) }
pub open spec fn rest(st: WSt) -> Seq<u8> { st.rem.subrange(ce(st), st.rem.len() as int) }

pub open spec fn pre(st: WSt, cfg: WCfg) -> Pre {
    let c = comp(st);
    if cs(st) >= st.rem.len() {
        Pre::Done
    } else if c.len() > NAME_MAX {
        Pre::Fail(WalkError::NameTooLong)
    } else if c =~= seq![0x2eu8] {
        Pre::Next(WSt { rem: rest(st), ..st })
    } else if c =~= seq![0x2eu8, 0x2eu8] {
        Pre::Next(WSt { cur: st.cur.subrange(0, ls(st.cur, st.cur.len() as int)), rem: rest(st), ..st })
    } else if st.cur.len() + 1 + c.len() > cfg.out_cap {
        Pre::Fail(WalkError::NameTooLong)
    } else {
        Pre::Ask(st.cur.push(0x2f) + c)
    }
}

/// Apply the filesystem's answer `a` for the component `pre` asked about.
pub open spec fn post(st: WSt, cfg: WCfg, a: Ans) -> Result<WSt, WalkError> {
    let cand = st.cur.push(0x2f) + comp(st);
    let r = rest(st);
    let last = nslash(st.rem, ce(st)) >= st.rem.len();
    let trailing = r.len() > 0;
    match a {
        Ans::Dir => Ok(WSt { cur: cand, rem: r, ..st }),
        Ans::Missing => if !last { Err(WalkError::NotFound) } else {
            Ok(WSt { cur: cand, rem: r, missing: true, ..st })
        },
        Ans::Other => if !last || trailing { Err(WalkError::NotDir) } else {
            Ok(WSt { cur: cand, rem: r, ..st })
        },
        Ans::Sym(t) => if last && !trailing && !cfg.follow {
            Ok(WSt { cur: cand, rem: r, link: true, ..st })
        } else if st.links >= cfg.max_links {
            Err(WalkError::Loop)
        } else if t.len() == 0 {
            Err(WalkError::NotFound)
        } else if has_nul_spec(t) {
            Err(WalkError::Invalid)
        } else if t.len() + r.len() > cfg.scr_cap {
            Err(WalkError::NameTooLong)
        } else {
            Ok(WSt {
                cur: if t[0] == 0x2f { Seq::empty() } else { st.cur },
                rem: t + r,
                links: st.links + 1,
                ..st
            })
        },
    }
}

/// One machine step from `a` to `b`, consuming lookup `q` iff it asked.
pub open spec fn trans(a: WSt, cfg: WCfg, q: Option<(Seq<u8>, Ans)>, b: WSt) -> bool {
    match pre(a, cfg) {
        Pre::Next(n) => q is None && b == n,
        Pre::Ask(p) => q is Some && q.unwrap().0 == p && post(a, cfg, q.unwrap().1) == Ok::<WSt, WalkError>(b),
        _ => false,
    }
}

/// What the walk returns: canonical path, `missing`, `link`.
pub type WRes = Result<(Seq<u8>, bool, bool), WalkError>;

pub open spec fn finish(a: WSt, cfg: WCfg) -> WRes {
    if a.cur.len() == 0 {
        if cfg.out_cap == 0 { Err(WalkError::NameTooLong) } else { Ok((seq![0x2fu8], a.missing, a.link)) }
    } else {
        Ok((a.cur, a.missing, a.link))
    }
}

/// The last state ends the walk (with lookup `q` if it asked and failed).
pub open spec fn fin(a: WSt, cfg: WCfg, q: Option<(Seq<u8>, Ans)>, rv: WRes) -> bool {
    match pre(a, cfg) {
        Pre::Done => rv == finish(a, cfg),
        Pre::Fail(e) => rv == Err::<(Seq<u8>, bool, bool), WalkError>(e),
        Pre::Ask(p) => q is Some && q.unwrap().0 == p && post(a, cfg, q.unwrap().1) is Err
            && rv == Err::<(Seq<u8>, bool, bool), WalkError>(post(a, cfg, q.unwrap().1)->Err_0),
        Pre::Next(_) => false,
    }
}

/// Start state: relative paths start at `cwd` (`/` is the empty prefix).
pub open spec fn init(cwd: Seq<u8>, raw: Seq<u8>) -> WSt {
    WSt {
        cur: if raw[0] != 0x2f && !(cwd =~= seq![0x2fu8]) { cwd } else { Seq::empty() },
        rem: raw,
        links: 0,
        missing: false,
        link: false,
    }
}

/// Errors raised before the machine starts.
pub open spec fn init_err(cwd: Seq<u8>, raw: Seq<u8>, cfg: WCfg) -> Option<WalkError> {
    if raw.len() == 0 {
        Some(WalkError::NotFound)
    } else if has_nul_spec(raw) {
        Some(WalkError::Invalid)
    } else if raw.len() > cfg.scr_cap {
        Some(WalkError::NameTooLong)
    } else if raw[0] != 0x2f && !(cwd =~= seq![0x2fu8]) && cwd.len() > cfg.out_cap {
        Some(WalkError::NameTooLong)
    } else {
        None
    }
}

/// `tr`/`qs` is a complete run of the machine from `cwd`/`raw` ending in `rv`.
pub open spec fn run(cwd: Seq<u8>, raw: Seq<u8>, cfg: WCfg, tr: Seq<WSt>, qs: Seq<Option<(Seq<u8>, Ans)>>, rv: WRes) -> bool {
    match init_err(cwd, raw, cfg) {
        Some(e) => rv == Err::<(Seq<u8>, bool, bool), WalkError>(e),
        None => {
            &&& tr.len() == qs.len()
            &&& tr.len() > 0
            &&& tr[0] == init(cwd, raw)
            &&& forall|i: int| 0 <= i < tr.len() - 1 ==> #[trigger] trans(tr[i], cfg, qs[i], tr[i + 1])
            &&& fin(tr.last(), cfg, qs.last(), rv)
        },
    }
}

/// The machine is deterministic: two runs with the same lookup answers
/// end in the same result (so `run` is a function of the filesystem).
pub proof fn lemma_trans_det(a: WSt, cfg: WCfg, q: Option<(Seq<u8>, Ans)>, b1: WSt, b2: WSt)
    requires trans(a, cfg, q, b1), trans(a, cfg, q, b2),
    ensures b1 == b2,
{
}

// Linux path-resolution properties of the machine, each for every state.

/// Slash runs are ignored: `a//b` and `a/b` step identically.
pub proof fn lemma_slashes(r: Seq<u8>, i: int)
    requires 0 <= i < r.len(), r[i] == 0x2f,
    ensures nslash(r, i) == nslash(r, i + 1),
{
}

/// `.` changes nothing but the remainder.
pub proof fn lemma_dot(st: WSt, cfg: WCfg)
    requires cs(st) < st.rem.len(), comp(st) =~= seq![0x2eu8],
    ensures pre(st, cfg) == Pre::Next(WSt { rem: rest(st), ..st }),
{
}

/// `..` drops exactly the last component and stays at the root (never
/// above it): the result is a canonical prefix of `cur`.
pub proof fn lemma_dotdot(st: WSt, cfg: WCfg)
    requires cs(st) < st.rem.len(), comp(st) =~= seq![0x2eu8, 0x2eu8], canon(st.cur),
    ensures
        pre(st, cfg) is Next,
        (pre(st, cfg)->Next_0).cur.len() <= st.cur.len(),
        (pre(st, cfg)->Next_0).cur =~= st.cur.subrange(0, (pre(st, cfg)->Next_0).cur.len() as int),
        canon((pre(st, cfg)->Next_0).cur),
        st.cur.len() == 0 ==> (pre(st, cfg)->Next_0).cur.len() == 0,
{
    lemma_ls_bounds(st.cur, st.cur.len() as int);
    let m = ls(st.cur, st.cur.len() as int);
    if m < st.cur.len() && st.cur.len() > 0 && st.cur[m] == 0x2f {
        lemma_cut(st.cur, m);
    } else {
        assert(st.cur.subrange(0, m) =~= Seq::<u8>::empty());
    }
}

pub proof fn lemma_ls_bounds(s: Seq<u8>, k: int)
    requires 0 <= k <= s.len(),
    ensures 0 <= ls(s, k) <= k, ls(s, k) < k ==> s[ls(s, k)] == 0x2f || ls(s, k) == 0,
        k > 0 ==> ls(s, k) < k,
    decreases k,
{
    if k > 0 && s[k - 1] != 0x2f { lemma_ls_bounds(s, k - 1); }
}

/// ELOOP exactly when a followed link would be expansion `max_links + 1`.
pub proof fn lemma_eloop(st: WSt, cfg: WCfg, t: Seq<u8>)
    requires
        pre(st, cfg) is Ask,
        !(nslash(st.rem, ce(st)) >= st.rem.len() && rest(st).len() == 0 && !cfg.follow),
    ensures
        (post(st, cfg, Ans::Sym(t)) == Err::<WSt, WalkError>(WalkError::Loop)) == (st.links >= cfg.max_links),
        post(st, cfg, Ans::Sym(t)) is Ok ==> (post(st, cfg, Ans::Sym(t))->Ok_0).links == st.links + 1,
{
}

/// ENAMETOOLONG for a component over `NAME_MAX` bytes, before any lookup.
pub proof fn lemma_name_max(st: WSt, cfg: WCfg)
    requires cs(st) < st.rem.len(), comp(st).len() > NAME_MAX,
    ensures pre(st, cfg) == Pre::Fail(WalkError::NameTooLong),
{
}

/// The resolved prefix stays canonical (root containment, for every
/// answer, through `..` and absolute or relative symlinks).
pub proof fn lemma_step_contained(a: WSt, cfg: WCfg, q: Option<(Seq<u8>, Ans)>, b: WSt)
    requires trans(a, cfg, q, b), canon(a.cur),
    ensures canon(b.cur),
{
    match pre(a, cfg) {
        Pre::Next(n) => {
            if comp(a) =~= seq![0x2eu8, 0x2eu8] { lemma_dotdot(a, cfg); }
        },
        Pre::Ask(p) => {
            lemma_comp_props(a);
            let c = comp(a);
            if !(c =~= seq![0x2eu8]) && !(c =~= seq![0x2eu8, 0x2eu8]) {
                assert(!(c.len() == 1 && c[0] == 0x2e)) by { if c.len() == 1 && c[0] == 0x2e { assert(c =~= seq![0x2eu8]); } }
                assert(!(c.len() == 2 && c[0] == 0x2e && c[1] == 0x2e)) by {
                    if c.len() == 2 && c[0] == 0x2e && c[1] == 0x2e { assert(c =~= seq![0x2eu8, 0x2eu8]); }
                }
                lemma_push(a.cur, c);
            }
        },
        _ => {},
    }
}

/// A component is non-empty and slash-free.
pub proof fn lemma_comp_props(st: WSt)
    requires cs(st) < st.rem.len(),
    ensures
        cs(st) < ce(st) <= st.rem.len(),
        forall|k: int| 0 <= k < comp(st).len() ==> #[trigger] comp(st)[k] != 0x2f,
        nslash(st.rem, 0) >= 0,
{
    lemma_nslash_props(st.rem, 0);
    lemma_nend_props(st.rem, cs(st));
}

pub proof fn lemma_nslash_props(r: Seq<u8>, i: int)
    requires 0 <= i <= r.len(),
    ensures i <= nslash(r, i) <= r.len(), nslash(r, i) < r.len() ==> r[nslash(r, i)] != 0x2f,
    decreases r.len() - i,
{
    if i < r.len() && r[i] == 0x2f { lemma_nslash_props(r, i + 1); }
}

pub proof fn lemma_nend_props(r: Seq<u8>, i: int)
    requires 0 <= i <= r.len(),
    ensures
        i <= nend(r, i) <= r.len(),
        forall|k: int| i <= k < nend(r, i) ==> #[trigger] r[k] != 0x2f,
        i < r.len() && r[i] != 0x2f ==> i < nend(r, i),
    decreases r.len() - i,
{
    if i < r.len() && r[i] != 0x2f { lemma_nend_props(r, i + 1); }
}


pub open spec fn cfg_of(follow: bool, max_links: u32, out_cap: usize, scr_cap: usize) -> WCfg {
    WCfg { follow, max_links: max_links as nat, out_cap: out_cap as nat, scr_cap: scr_cap as nat }
}

/// Exec state as a machine state.
pub open spec fn st_of(out: Seq<u8>, n: usize, scratch: Seq<u8>, pos: usize, links: u32, missing: bool, link: bool) -> WSt {
    WSt {
        cur: out.subrange(0, n as int),
        rem: scratch.subrange(pos as int, scratch.len() as int),
        links: links as nat,
        missing,
        link,
    }
}

pub open spec fn wview(r: Result<Walked, WalkError>, o: Seq<u8>) -> WRes {
    match r {
        Ok(w) => Ok((o.subrange(0, w.len as int), w.missing, w.link)),
        Err(e) => Err(e),
    }
}

} // verus!

/// The lookup the walk asks about canonical absolute prefixes. Any closure
/// `FnMut(&[u8]) -> Node` is one; the proof assumes nothing about answers.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub trait Lookup<'s> {
    fn lookup(&mut self, p: &[u8]) -> Node<'s>;
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl<'s, F: FnMut(&[u8]) -> Node<'s>> Lookup<'s> for F {
    fn lookup(&mut self, p: &[u8]) -> Node<'s> {
        self(p)
    }
}

#[cfg_attr(verus_keep_ghost, verifier::external_body)]
fn lookup_prefix<'s, L: Lookup<'s>>(l: &mut L, out: &[u8], n: usize) -> Node<'s> {
    l.lookup(&out[..n])
}

#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures r == has_nul_spec(b@),
))]
fn has_nul(b: &[u8]) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= b.len(), forall|k: int| 0 <= k < i ==> b@[k] != 0,
        decreases b.len() - i,
    ))]
    while i < b.len() {
        if b[i] == 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// `..`: drop the last component of the canonical prefix `out[..n]`.
#[cfg_attr(verus_keep_ghost, verus_spec(m =>
    requires n <= out.len(), canon(out@.subrange(0, n as int)),
    ensures m <= n, canon(out@.subrange(0, m as int)),
        m == ls(out@.subrange(0, n as int), n as int),
))]
fn pop(out: &[u8], n: usize) -> usize {
    let mut k = n;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant k <= n, n <= out.len(),
            ls(out@.subrange(0, n as int), k as int) == ls(out@.subrange(0, n as int), n as int),
        decreases k,
    ))]
    while k > 0 && out[k - 1] != b'/' {
        k -= 1;
    }
    if k == 0 {
        return 0;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        let s = out@.subrange(0, n as int);
        if k - 1 < n {
            assert(s[k - 1] == 0x2f);
            lemma_cut(s, k - 1);
            assert(s.subrange(0, k - 1) =~= out@.subrange(0, k - 1));
        }
    }
    if k - 1 < n { k - 1 } else { 0 }
}

/// Append `/` + `scratch[start..pos]` to the canonical prefix `out[..n]`;
/// `None` if it does not fit (ENAMETOOLONG).
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        n <= old(out).len(),
        start < pos <= scratch.len(),
        canon(old(out)@.subrange(0, n as int)),
        forall|k: int| start <= k < pos ==> #[trigger] scratch@[k] != 0x2f,
        !(pos - start == 1 && scratch@[start as int] == 0x2e),
        !(pos - start == 2 && scratch@[start as int] == 0x2e && scratch@[start + 1] == 0x2e),
    ensures
        final(out).len() == old(out).len(),
        match r {
            Some(m) => m <= final(out).len() && canon(final(out)@.subrange(0, m as int))
                && final(out)@.subrange(0, n as int) =~= old(out)@.subrange(0, n as int)
                && m == n + 1 + (pos - start)
                && final(out)@.subrange(0, m as int) =~= old(out)@.subrange(0, n as int).push(0x2f)
                    + scratch@.subrange(start as int, pos as int),
            None => final(out)@ =~= old(out)@,
        },
        (r is None) == (n + 1 + (pos - start) > old(out).len()),
))]
fn push(out: &mut [u8], n: usize, scratch: &[u8], start: usize, pos: usize) -> Option<usize> {
    let clen = pos - start;
    if clen >= out.len() || n >= out.len() - clen {
        return None;
    }
    out[n] = b'/';
    let mut k = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            k <= clen, clen == pos - start, pos <= scratch.len(), n + 1 + clen <= out.len(),
            out.len() == old(out).len(),
            out@.subrange(0, n as int) =~= old(out)@.subrange(0, n as int),
            out@[n as int] == 0x2f,
            forall|j: int| 0 <= j < k ==> #[trigger] out@[n + 1 + j] == scratch@[start + j],
        decreases clen - k,
    ))]
    while k < clen {
        out[n + 1 + k] = scratch[start + k];
        k += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        let s = old(out)@.subrange(0, n as int);
        let c = scratch@.subrange(start as int, pos as int);
        assert forall|j: int| 0 <= j < c.len() implies #[trigger] c[j] != 0x2f by {
            assert(c[j] == scratch@[start + j]);
        }
        lemma_push(s, c);
        let t = s.push(0x2f) + c;
        assert forall|j: int| 0 <= j < n + 1 + clen implies #[trigger] out@[j] == t[j] by {
            if j < n {
                assert(out@.subrange(0, n as int)[j] == old(out)@.subrange(0, n as int)[j]);
            } else if j > n {
                let q = j - n - 1;
                assert(out@[n + 1 + q] == scratch@[start + q]);
                assert(c[q] == scratch@[start + q]);
            }
        }
        assert(out@.subrange(0, (n + 1 + clen) as int) =~= s.push(0x2f) + c);
    }
    Some(n + 1 + clen)
}

/// Resolve `raw` against the canonical absolute `cwd` (a cwd or dirfd path).
///
/// `out` receives the canonical absolute path; `scratch` holds the unwalked
/// remainder (grown leftwards as links expand). Both must be at least
/// `PATH_MAX` bytes in production; smaller buffers only make long inputs
/// ENAMETOOLONG. `lookup` is asked about canonical absolute prefixes only.
///
/// Containment: `out` only ever holds `/name` components appended to `cwd`
/// or to the root, `..` pops one component and stops at the root, and an
/// absolute link target resets `out` to the root, so the result can never
/// name anything above `/`. Proved by Verus for every input length, every
/// symlink depth (`max_links`) and every filesystem (`walk_in`, crate root
/// `crates/kernel/verus/pathwalk.rs`), plus the bounded Kani
/// `prove_walk_contained` against `mounts::is_normalized_bytes`.
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
pub fn walk<'s>(
    cwd: &[u8],
    raw: &[u8],
    follow_last: bool,
    max_links: u32,
    mut lookup: impl FnMut(&[u8]) -> Node<'s>,
    out: &mut [u8],
    scratch: &mut [u8],
) -> Result<Walked, WalkError> {
    walk_in(cwd, raw, follow_last, max_links, &mut lookup, out, scratch)
}

/// [`walk`] over a [`Lookup`]; the verified body.
///
/// Functional correctness: the result is exactly the end of a run of the
/// spec machine (`run`: `pre`/`post`/`trans`/`fin`) whose lookups are the
/// ones this walk made, for every answer sequence. Termination: at most
/// `max_links` expansions, each other step consumes remainder bytes.
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        cwd@ == seq![0x2fu8] || canon(cwd@),
    ensures
        final(out).len() == old(out).len(),
        match r {
            Ok(w) => w.len <= final(out).len() && contained(final(out)@.subrange(0, w.len as int))
                && w.trailing_slash == (raw@.last() == 0x2f),
            Err(_) => true,
        },
        exists|tr: Seq<WSt>, qs: Seq<Option<(Seq<u8>, Ans)>>|
            #[trigger] run(cwd@, raw@, cfg_of(follow_last, max_links, old(out).len(), old(scratch).len()), tr, qs, wview(r, final(out)@)),
))]
pub fn walk_in<'s, L: Lookup<'s>>(
    cwd: &[u8],
    raw: &[u8],
    follow_last: bool,
    max_links: u32,
    lookup: &mut L,
    out: &mut [u8],
    scratch: &mut [u8],
) -> Result<Walked, WalkError> {
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost cfg = cfg_of(follow_last, max_links, out.len(), scratch.len());
        let ghost tr0 = Seq::<WSt>::empty();
        let ghost qs0 = Seq::<Option<(Seq<u8>, Ans)>>::empty();
    }
    if raw.len() == 0 {
        #[cfg(verus_keep_ghost)]
        proof! { assert(run(cwd@, raw@, cfg, tr0, qs0, wview(Err(WalkError::NotFound), out@))); }
        return Err(WalkError::NotFound);
    }
    if has_nul(raw) {
        #[cfg(verus_keep_ghost)]
        proof! { assert(run(cwd@, raw@, cfg, tr0, qs0, wview(Err(WalkError::Invalid), out@))); }
        return Err(WalkError::Invalid);
    }
    if raw.len() > scratch.len() {
        #[cfg(verus_keep_ghost)]
        proof! { assert(run(cwd@, raw@, cfg, tr0, qs0, wview(Err(WalkError::NameTooLong), out@))); }
        return Err(WalkError::NameTooLong);
    }
    let end = scratch.len();
    let mut pos = end - raw.len();
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= raw.len(), pos + raw.len() == end, end == scratch.len(),
            scratch.len() == old(scratch).len(),
            forall|j: int| 0 <= j < i ==> #[trigger] scratch@[pos + j] == raw@[j],
        decreases raw.len() - i,
    ))]
    while i < raw.len() {
        scratch[pos + i] = raw[i];
        i += 1;
    }
    #[cfg(verus_keep_ghost)]
    proof! {
        assert forall|j: int| 0 <= j < raw.len() implies #[trigger] scratch@.subrange(pos as int, end as int)[j] == raw@[j] by {
            assert(scratch@[pos + j] == raw@[j]);
        }
        assert(scratch@.subrange(pos as int, end as int) =~= raw@);
    }
    let mut n = 0;
    let root = cwd.len() == 1 && cwd[0] == b'/';
    #[cfg(verus_keep_ghost)]
    proof! {
        if root { assert(cwd@ =~= seq![0x2fu8]); }
        if cwd@ =~= seq![0x2fu8] { assert(cwd.len() == 1 && cwd[0] == 0x2f); }
    }
    if raw[0] != b'/' && !root {
        // `cwd` is canonical; "/" is the empty root prefix.
        if cwd.len() > out.len() {
            #[cfg(verus_keep_ghost)]
            proof! { assert(run(cwd@, raw@, cfg, tr0, qs0, wview(Err(WalkError::NameTooLong), out@))); }
            return Err(WalkError::NameTooLong);
        }
        let mut k = 0;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                k <= cwd.len(), cwd.len() <= out.len(), out.len() == old(out).len(),
                forall|j: int| 0 <= j < k ==> #[trigger] out@[j] == cwd@[j],
            decreases cwd.len() - k,
        ))]
        while k < cwd.len() {
            out[k] = cwd[k];
            k += 1;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(out@.subrange(0, cwd.len() as int) =~= cwd@);
        }
        n = cwd.len();
    }
    let mut links = 0u32;
    let mut res = Walked {
        len: 0,
        missing: false,
        link: false,
        trailing_slash: raw[raw.len() - 1] == b'/',
    };
    #[cfg(verus_keep_ghost)]
    proof_decl! {
        let ghost mut tr = seq![init(cwd@, raw@)];
        let ghost mut qs = Seq::<Option<(Seq<u8>, Ans)>>::empty();
        assert(out@.subrange(0, n as int) =~= init(cwd@, raw@).cur);
        if n == 0 { assert(canon(out@.subrange(0, 0))); }
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            pos <= end, end == scratch.len(), n <= out.len(), out.len() == old(out).len(),
            scratch.len() == old(scratch).len(),
            canon(out@.subrange(0, n as int)),
            links <= max_links,
            cfg == cfg_of(follow_last, max_links, out.len(), scratch.len()),
            init_err(cwd@, raw@, cfg) is None,
            res.trailing_slash == (raw@.last() == 0x2f),
            tr.len() == qs.len() + 1,
            tr[0] == init(cwd@, raw@),
            forall|j: int| 0 <= j < tr.len() - 1 ==> #[trigger] trans(tr[j], cfg, qs[j], tr[j + 1]),
        invariant_except_break
            tr.last() == st_of(out@, n, scratch@, pos, links, res.missing, res.link),
        ensures
            pos <= end, end == scratch.len(), n <= out.len(), out.len() == old(out).len(),
            canon(out@.subrange(0, n as int)),
            init_err(cwd@, raw@, cfg) is None,
            res.trailing_slash == (raw@.last() == 0x2f),
            tr.len() == qs.len() + 1,
            tr[0] == init(cwd@, raw@),
            forall|j: int| 0 <= j < tr.len() - 1 ==> #[trigger] trans(tr[j], cfg, qs[j], tr[j + 1]),
            tr.last().cur == out@.subrange(0, n as int),
            tr.last().missing == res.missing,
            tr.last().link == res.link,
            pre(tr.last(), cfg) == Pre::Done,
        decreases max_links - links, end - pos,
    ))]
    loop {
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            let ghost pos0 = pos as int;
            let ghost st = tr.last();
            let ghost rem0 = scratch@.subrange(pos0, end as int);
            lemma_nslash_props(rem0, 0);
        }
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant pos0 <= pos <= end, end == scratch.len(),
                rem0 == scratch@.subrange(pos0, end as int), 0 <= pos0, rem0.len() == end - pos0,
                pos - pos0 <= nslash(rem0, 0),
                nslash(rem0, pos - pos0) == nslash(rem0, 0),
            decreases end - pos,
        ))]
        while pos < end && scratch[pos] == b'/' {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(rem0[pos - pos0] == scratch@[pos as int]);
                lemma_nslash_props(rem0, pos - pos0 + 1);
            }
            pos += 1;
        }
        if pos == end {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(st.rem == rem0);
                lemma_nslash_props(rem0, rem0.len() as int);
                assert(cs(st) >= st.rem.len());
            }
            break;
        }
        let start = pos;
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(start - pos0 == cs(st));
            lemma_nend_props(rem0, start - pos0);
        }
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                pos0 <= start <= pos <= end, end == scratch.len(),
                rem0 == scratch@.subrange(pos0, end as int), 0 <= pos0, rem0.len() == end - pos0,
                forall|k: int| start <= k < pos ==> #[trigger] scratch@[k] != 0x2f,
                pos - pos0 <= nend(rem0, start - pos0),
                nend(rem0, pos - pos0) == nend(rem0, start - pos0),
            decreases end - pos,
        ))]
        while pos < end && scratch[pos] != b'/' {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(rem0[pos - pos0] == scratch@[pos as int]);
                lemma_nend_props(rem0, pos - pos0 + 1);
            }
            pos += 1;
        }
        let clen = pos - start;
        // Last component: only slashes (if anything) remain.
        let mut k = pos;
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(pos - pos0 == ce(st));
            assert(comp(st) =~= scratch@.subrange(start as int, pos as int));
            assert(rest(st) =~= scratch@.subrange(pos as int, end as int));
            lemma_nslash_props(rem0, pos - pos0);
        }
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant pos0 <= pos <= k <= end, end == scratch.len(),
                rem0 == scratch@.subrange(pos0, end as int), 0 <= pos0, rem0.len() == end - pos0,
                k - pos0 <= nslash(rem0, pos - pos0),
                nslash(rem0, k - pos0) == nslash(rem0, pos - pos0),
            decreases end - k,
        ))]
        while k < end && scratch[k] == b'/' {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(rem0[k - pos0] == scratch@[k as int]);
                lemma_nslash_props(rem0, k - pos0 + 1);
            }
            k += 1;
        }
        let last = k == end;
        let trailing = pos < end;
        #[cfg(verus_keep_ghost)]
        proof! {
            assert(last == (nslash(st.rem, ce(st)) >= st.rem.len()));
            assert(trailing == (rest(st).len() > 0));
        }
        if clen > NAME_MAX {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(run(cwd@, raw@, cfg, tr, qs.push(None), wview(Err(WalkError::NameTooLong), out@)));
            }
            return Err(WalkError::NameTooLong);
        }
        let dot = scratch[start] == b'.';
        if clen == 1 && dot {
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(comp(st) =~= seq![0x2eu8]);
                let nx = st_of(out@, n, scratch@, pos, links, res.missing, res.link);
                assert(trans(st, cfg, None, nx));
                tr = tr.push(nx);
                qs = qs.push(None);
            }
            continue;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            if comp(st) =~= seq![0x2eu8] { assert(comp(st)[0] == 0x2e); }
        }
        if clen == 2 && dot && scratch[start + 1] == b'.' {
            #[cfg(verus_keep_ghost)]
            proof_decl! { let ghost cur0 = out@.subrange(0, n as int); }
            n = pop(out, n);
            #[cfg(verus_keep_ghost)]
            proof! {
                assert(comp(st) =~= seq![0x2eu8, 0x2eu8]);
                let nx = st_of(out@, n, scratch@, pos, links, res.missing, res.link);
                assert(nx.cur =~= cur0.subrange(0, ls(cur0, cur0.len() as int)));
                assert(trans(st, cfg, None, nx));
                tr = tr.push(nx);
                qs = qs.push(None);
            }
            continue;
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            if comp(st) =~= seq![0x2eu8, 0x2eu8] { assert(comp(st)[0] == 0x2e && comp(st)[1] == 0x2e); }
        }
        let cand = match push(out, n, scratch, start, pos) {
            Some(c) => c,
            None => {
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert(run(cwd@, raw@, cfg, tr, qs.push(None), wview(Err(WalkError::NameTooLong), out@)));
                }
                return Err(WalkError::NameTooLong);
            }
        };
        let node = lookup_prefix(lookup, out, cand);
        #[cfg(verus_keep_ghost)]
        proof_decl! {
            let ghost q = Some((out@.subrange(0, cand as int), ans_of(node)));
            assert(pre(st, cfg) == Pre::Ask(out@.subrange(0, cand as int)));
        }
        match node {
            Node::Dir => n = cand,
            Node::Missing => {
                if !last {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(run(cwd@, raw@, cfg, tr, qs.push(q), wview(Err(WalkError::NotFound), out@))); }
                    return Err(WalkError::NotFound);
                }
                n = cand;
                res.missing = true;
            }
            Node::Other => {
                if !last || trailing {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(run(cwd@, raw@, cfg, tr, qs.push(q), wview(Err(WalkError::NotDir), out@))); }
                    return Err(WalkError::NotDir);
                }
                n = cand;
            }
            Node::Symlink(target) => {
                if last && !trailing && !follow_last {
                    n = cand;
                    res.link = true;
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        let nx = st_of(out@, n, scratch@, pos, links, res.missing, res.link);
                        assert(trans(st, cfg, q, nx));
                        tr = tr.push(nx);
                        qs = qs.push(q);
                    }
                    continue;
                }
                if links >= max_links {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(run(cwd@, raw@, cfg, tr, qs.push(q), wview(Err(WalkError::Loop), out@))); }
                    return Err(WalkError::Loop);
                }
                links += 1;
                if target.len() == 0 {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(run(cwd@, raw@, cfg, tr, qs.push(q), wview(Err(WalkError::NotFound), out@))); }
                    return Err(WalkError::NotFound);
                }
                if has_nul(target) {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(run(cwd@, raw@, cfg, tr, qs.push(q), wview(Err(WalkError::Invalid), out@))); }
                    return Err(WalkError::Invalid);
                }
                // Splice `target` in front of the unwalked remainder, which
                // is empty or starts at the `/` after the link's name (a
                // `link/` keeps its trailing slash on the target).
                if target.len() > pos {
                    #[cfg(verus_keep_ghost)]
                    proof! { assert(run(cwd@, raw@, cfg, tr, qs.push(q), wview(Err(WalkError::NameTooLong), out@))); }
                    return Err(WalkError::NameTooLong);
                }
                #[cfg(verus_keep_ghost)]
                proof_decl! { let ghost rest0 = scratch@.subrange(pos as int, end as int); let ghost p1 = pos; }
                pos -= target.len();
                let mut t = 0;
                #[cfg_attr(verus_keep_ghost, verus_spec(
                    invariant t <= target.len(), pos + target.len() == p1, p1 <= end, end == scratch.len(),
                        scratch.len() == old(scratch).len(),
                        scratch@.subrange(p1 as int, end as int) == rest0,
                        forall|j: int| 0 <= j < t ==> #[trigger] scratch@[pos + j] == target@[j],
                    decreases target.len() - t,
                ))]
                while t < target.len() {
                    #[cfg(verus_keep_ghost)]
                    proof_decl! { let ghost s0 = scratch@; }
                    scratch[pos + t] = target[t];
                    #[cfg(verus_keep_ghost)]
                    proof! {
                        assert(scratch@.subrange(p1 as int, end as int) =~= s0.subrange(p1 as int, end as int));
                    }
                    t += 1;
                }
                // The link is resolved relative to its own directory (`n`
                // unchanged) or, if absolute, from the tenant root.
                if target[0] == b'/' {
                    n = 0;
                }
                #[cfg(verus_keep_ghost)]
                proof! {
                    assert forall|j: int| 0 <= j < end - pos implies #[trigger] scratch@.subrange(pos as int, end as int)[j] == (target@ + rest0)[j] by {
                        if j < target.len() {
                            assert(scratch@[pos + j] == target@[j]);
                        } else {
                            assert(scratch@.subrange(p1 as int, end as int)[j - target.len()] == rest0[j - target.len()]);
                        }
                    }
                    assert(scratch@.subrange(pos as int, end as int) =~= target@ + rest0);
                    if n == 0 { assert(canon(out@.subrange(0, 0))); assert(out@.subrange(0, 0) =~= Seq::<u8>::empty()); }
                    let nx = st_of(out@, n, scratch@, pos, links, res.missing, res.link);
                    assert(trans(st, cfg, q, nx));
                    tr = tr.push(nx);
                    qs = qs.push(q);
                }
                continue;
            }
        }
        #[cfg(verus_keep_ghost)]
        proof! {
            let nx = st_of(out@, n, scratch@, pos, links, res.missing, res.link);
            assert(trans(st, cfg, q, nx));
            tr = tr.push(nx);
            qs = qs.push(q);
        }
    }
    if n == 0 {
        if out.len() == 0 {
            #[cfg(verus_keep_ghost)]
            proof! { assert(run(cwd@, raw@, cfg, tr, qs.push(None), wview(Err(WalkError::NameTooLong), out@))); }
            return Err(WalkError::NameTooLong);
        }
        out[0] = b'/';
        n = 1;
        #[cfg(verus_keep_ghost)]
        proof! { assert(out@.subrange(0, 1) =~= seq![0x2fu8]); }
    }
    res.len = n;
    #[cfg(verus_keep_ghost)]
    proof! { assert(run(cwd@, raw@, cfg, tr, qs.push(None), wview(Ok(res), out@))); }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;

    enum E {
        D,
        F,
        L(&'static str),
    }

    fn fs() -> BTreeMap<&'static str, E> {
        let mut m = BTreeMap::new();
        m.insert("/w", E::D);
        m.insert("/w/f", E::F);
        m.insert("/w/d", E::D);
        m.insert("/w/up", E::L("../../../../.."));
        m.insert("/w/abs", E::L("/etc/passwd"));
        m.insert("/w/root", E::L("/"));
        m.insert("/w/absd", E::L("/../../w/d"));
        m.insert("/w/rel", E::L("d"));
        m.insert("/w/loop", E::L("loop"));
        m.insert("/w/dangling", E::L("nowhere"));
        m.insert("/w/tof", E::L("f"));
        m.insert("/w/empty", E::L(""));
        m
    }

    fn run(cwd: &str, raw: &str, follow: bool) -> Result<(String, Walked), WalkError> {
        let m = fs();
        let mut out = vec![0u8; PATH_MAX];
        let mut scratch = vec![0u8; PATH_MAX];
        let w = walk(
            cwd.as_bytes(),
            raw.as_bytes(),
            follow,
            MAXSYMLINKS,
            |p| match m.get(core::str::from_utf8(p).unwrap()) {
                None => Node::Missing,
                Some(E::D) => Node::Dir,
                Some(E::F) => Node::Other,
                Some(E::L(t)) => Node::Symlink(t.as_bytes()),
            },
            &mut out,
            &mut scratch,
        )?;
        Ok((String::from_utf8(out[..w.len].to_vec()).unwrap(), w))
    }

    fn path(cwd: &str, raw: &str) -> Result<String, WalkError> {
        run(cwd, raw, true).map(|(p, _)| p)
    }

    #[test]
    fn linux_exact_dotdot_and_enotdir() {
        assert_eq!(path("/", "/w/f/.."), Err(WalkError::NotDir));
        assert_eq!(path("/", "/w/f/"), Err(WalkError::NotDir));
        assert_eq!(path("/", "/w/f/."), Err(WalkError::NotDir));
        assert_eq!(path("/", "/w/f/x"), Err(WalkError::NotDir));
        assert_eq!(path("/", "/w/missing/../f"), Err(WalkError::NotFound));
        assert_eq!(path("/", "/w/d/../f").unwrap(), "/w/f");
        assert_eq!(path("/w", "../../../w/./f").unwrap(), "/w/f");
        assert_eq!(path("/", "").unwrap_err(), WalkError::NotFound);
        let (p, w) = run("/w", "new", true).unwrap();
        assert!(p == "/w/new" && w.missing);
        assert!(run("/w", "new/", true).unwrap().1.trailing_slash);
    }

    #[test]
    fn symlinks_stay_in_the_tenant_root() {
        // `..` through a link clamps at the tenant root, like chroot.
        assert_eq!(path("/", "/w/up").unwrap(), "/");
        assert_eq!(path("/", "/w/up/w/f").unwrap(), "/w/f");
        // Absolute targets restart at the tenant root, never the host's.
        assert_eq!(path("/", "/w/abs"), Err(WalkError::NotFound)); // no /etc here
        assert_eq!(path("/", "/w/absd/../f").unwrap(), "/w/f");
        assert_eq!(path("/", "/w/root/w/d").unwrap(), "/w/d");
        assert_eq!(path("/w", "rel/../f").unwrap(), "/w/f");
        // `..` after a link is relative to the target, not lexical.
        assert_eq!(path("/", "/w/rel/..").unwrap(), "/w");
        assert_eq!(path("/", "/w/tof/.."), Err(WalkError::NotDir));
        // A final link to a file resolves to the file; `link/` does not.
        assert_eq!(path("/", "/w/tof").unwrap(), "/w/f");
        assert_eq!(path("/", "/w/tof/"), Err(WalkError::NotDir));
        assert_eq!(path("/", "/w/loop"), Err(WalkError::Loop));
        assert_eq!(path("/", "/w/loop/x"), Err(WalkError::Loop));
        assert_eq!(path("/", "/w/empty"), Err(WalkError::NotFound));
        let (p, w) = run("/", "/w/dangling", true).unwrap();
        assert!(p == "/w/nowhere" && w.missing);
        // O_NOFOLLOW / lstat: the final link itself, but not on `link/`.
        let (p, w) = run("/", "/w/rel", false).unwrap();
        assert!(p == "/w/rel" && w.link);
        assert_eq!(run("/", "/w/rel/", false).unwrap().0, "/w/d");
        assert_eq!(run("/", "/w/up/w", false).unwrap().0, "/w");
    }

    #[test]
    fn errno_limits() {
        let long = "x".repeat(NAME_MAX + 1);
        assert_eq!(path("/", &long), Err(WalkError::NameTooLong));
        let big = "/".repeat(PATH_MAX + 1);
        assert_eq!(path("/", &big), Err(WalkError::NameTooLong));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::mounts::is_normalized_bytes;

    /// Proof (P1.1, symlink containment): for every raw path of up to 3 bytes
    /// over `/ . a`, every canonical cwd among `/`, `/a`, and every
    /// filesystem state (each lookup answers arbitrarily: missing, dir,
    /// non-dir, or a link to one of the hostile targets `/`, `..`, `/..`,
    /// `a`), the production `walk` (with up to 2 link expansions)
    /// either fails or yields a canonical absolute path
    /// (`mounts::is_normalized_bytes`): absolute targets and `..` through
    /// links can never reach above the tenant root.
    #[kani::proof]
    #[kani::unwind(14)]
    fn prove_walk_contained() {
        const N: usize = 3;
        let len: usize = kani::any();
        kani::assume(len <= N);
        let mut raw = [0u8; N];
        for b in raw.iter_mut() {
            let c: u8 = kani::any();
            kani::assume(c == b'/' || c == b'.' || c == b'a');
            *b = c;
        }
        let cwd: &[u8] = if kani::any() { b"/" } else { b"/a" };
        const TARGETS: [&[u8]; 4] = [b"/", b"..", b"/..", b"a"];
        let mut out = [0u8; 8];
        let mut scratch = [0u8; 8];
        let r = walk(
            cwd,
            &raw[..len],
            kani::any(),
            2,
            |_p| match kani::any::<u8>() % 4 {
                0 => Node::Missing,
                1 => Node::Dir,
                2 => Node::Other,
                _ => Node::Symlink(TARGETS[kani::any::<usize>() % TARGETS.len()]),
            },
            &mut out,
            &mut scratch,
        );
        if let Ok(w) = r {
            assert!(w.len <= out.len());
            assert!(is_normalized_bytes(&out[..w.len]));
        }
    }
}
