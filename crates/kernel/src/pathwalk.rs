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

#[cfg_attr(verus_keep_ghost, verus_verify)]
fn has_nul(b: &[u8]) -> bool {
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= b.len(),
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
))]
fn pop(out: &[u8], n: usize) -> usize {
    let mut k = n;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant k <= n, n <= out.len(),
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
                && final(out)@.subrange(0, n as int) =~= old(out)@.subrange(0, n as int),
            None => final(out)@ =~= old(out)@,
        },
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
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    requires
        cwd@ == seq![0x2fu8] || canon(cwd@),
    ensures
        final(out).len() == old(out).len(),
        match r {
            Ok(w) => w.len <= final(out).len() && contained(final(out)@.subrange(0, w.len as int)),
            Err(_) => true,
        },
))]
#[cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]
pub fn walk_in<'s, L: Lookup<'s>>(
    cwd: &[u8],
    raw: &[u8],
    follow_last: bool,
    max_links: u32,
    lookup: &mut L,
    out: &mut [u8],
    scratch: &mut [u8],
) -> Result<Walked, WalkError> {
    if raw.len() == 0 {
        return Err(WalkError::NotFound);
    }
    if has_nul(raw) {
        return Err(WalkError::Invalid);
    }
    if raw.len() > scratch.len() {
        return Err(WalkError::NameTooLong);
    }
    let end = scratch.len();
    let mut pos = end - raw.len();
    let mut i = 0;
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant i <= raw.len(), pos + raw.len() == end, end == scratch.len(),
        decreases raw.len() - i,
    ))]
    while i < raw.len() {
        scratch[pos + i] = raw[i];
        i += 1;
    }
    let mut n = 0;
    if raw[0] != b'/' && !(cwd.len() == 1 && cwd[0] == b'/') {
        // `cwd` is canonical; "/" is the empty root prefix.
        if cwd.len() > out.len() {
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
    #[cfg_attr(verus_keep_ghost, verus_spec(
        invariant
            pos <= end, end == scratch.len(), n <= out.len(), out.len() == old(out).len(),
            canon(out@.subrange(0, n as int)),
    ))]
    loop {
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant pos <= end, end == scratch.len(),
            decreases end - pos,
        ))]
        while pos < end && scratch[pos] == b'/' {
            pos += 1;
        }
        if pos == end {
            break;
        }
        let start = pos;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant
                start <= pos <= end, end == scratch.len(),
                forall|k: int| start <= k < pos ==> #[trigger] scratch@[k] != 0x2f,
            decreases end - pos,
        ))]
        while pos < end && scratch[pos] != b'/' {
            pos += 1;
        }
        let clen = pos - start;
        // Last component: only slashes (if anything) remain.
        let mut k = pos;
        #[cfg_attr(verus_keep_ghost, verus_spec(
            invariant pos <= k <= end, end == scratch.len(),
            decreases end - k,
        ))]
        while k < end && scratch[k] == b'/' {
            k += 1;
        }
        let last = k == end;
        let trailing = pos < end;
        if clen > NAME_MAX {
            return Err(WalkError::NameTooLong);
        }
        let dot = scratch[start] == b'.';
        if clen == 1 && dot {
            continue;
        }
        if clen == 2 && dot && scratch[start + 1] == b'.' {
            n = pop(out, n);
            continue;
        }
        let cand = match push(out, n, scratch, start, pos) {
            Some(c) => c,
            None => return Err(WalkError::NameTooLong),
        };
        match lookup_prefix(lookup, out, cand) {
            Node::Dir => n = cand,
            Node::Missing => {
                if !last {
                    return Err(WalkError::NotFound);
                }
                n = cand;
                res.missing = true;
            }
            Node::Other => {
                if !last || trailing {
                    return Err(WalkError::NotDir);
                }
                n = cand;
            }
            Node::Symlink(target) => {
                if last && !trailing && !follow_last {
                    n = cand;
                    res.link = true;
                    continue;
                }
                if links >= max_links {
                    return Err(WalkError::Loop);
                }
                links += 1;
                if target.len() == 0 {
                    return Err(WalkError::NotFound);
                }
                if has_nul(target) {
                    return Err(WalkError::Invalid);
                }
                // Splice `target` in front of the unwalked remainder, which
                // is empty or starts at the `/` after the link's name (a
                // `link/` keeps its trailing slash on the target).
                if target.len() > pos {
                    return Err(WalkError::NameTooLong);
                }
                pos -= target.len();
                let mut t = 0;
                #[cfg_attr(verus_keep_ghost, verus_spec(
                    invariant t <= target.len(), pos + target.len() <= end, end == scratch.len(),
                    decreases target.len() - t,
                ))]
                while t < target.len() {
                    scratch[pos + t] = target[t];
                    t += 1;
                }
                // The link is resolved relative to its own directory (`n`
                // unchanged) or, if absolute, from the tenant root.
                if target[0] == b'/' {
                    n = 0;
                }
            }
        }
    }
    if n == 0 {
        if out.len() == 0 {
            return Err(WalkError::NameTooLong);
        }
        out[0] = b'/';
        n = 1;
    }
    res.len = n;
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
