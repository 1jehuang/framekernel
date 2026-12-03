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
pub const MAXSYMLINKS: u32 = 40;
/// Linux `NAME_MAX`.
pub const NAME_MAX: usize = 255;
/// Linux `PATH_MAX` (including the NUL).
pub const PATH_MAX: usize = 4096;

/// What a canonical absolute path names, as seen by the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Node<'a> {
    Missing,
    Dir,
    /// Regular file, socket or any other non-directory, non-link inode.
    Other,
    /// A symbolic link and its target bytes.
    Symlink(&'a [u8]),
}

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
/// name anything above `/` (proved by `prove_walk_contained`).
pub fn walk<'s>(
    cwd: &[u8],
    raw: &[u8],
    follow_last: bool,
    max_links: u32,
    mut lookup: impl FnMut(&[u8]) -> Node<'s>,
    out: &mut [u8],
    scratch: &mut [u8],
) -> Result<Walked, WalkError> {
    if raw.is_empty() {
        return Err(WalkError::NotFound);
    }
    if raw.contains(&0) {
        return Err(WalkError::Invalid);
    }
    if raw.len() > scratch.len() {
        return Err(WalkError::NameTooLong);
    }
    let end = scratch.len();
    let mut pos = end - raw.len();
    scratch[pos..].copy_from_slice(raw);
    let mut n = 0;
    if raw[0] != b'/' {
        // `cwd` is canonical; "/" is the empty root prefix.
        let c = if cwd == b"/" { &[][..] } else { cwd };
        if c.len() > out.len() {
            return Err(WalkError::NameTooLong);
        }
        out[..c.len()].copy_from_slice(c);
        n = c.len();
    }
    let mut links = 0u32;
    let mut res = Walked {
        len: 0,
        missing: false,
        link: false,
        trailing_slash: raw[raw.len() - 1] == b'/',
    };
    loop {
        while pos < end && scratch[pos] == b'/' {
            pos += 1;
        }
        if pos == end {
            break;
        }
        let start = pos;
        while pos < end && scratch[pos] != b'/' {
            pos += 1;
        }
        let clen = pos - start;
        // Last component: only slashes (if anything) remain.
        let mut k = pos;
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
            while n > 0 && out[n - 1] != b'/' {
                n -= 1;
            }
            n = n.saturating_sub(1);
            continue;
        }
        let cand = n + 1 + clen;
        if cand > out.len() {
            return Err(WalkError::NameTooLong);
        }
        out[n] = b'/';
        out[n + 1..cand].copy_from_slice(&scratch[start..pos]);
        match lookup(&out[..cand]) {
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
                links += 1;
                if links > max_links {
                    return Err(WalkError::Loop);
                }
                if target.is_empty() {
                    return Err(WalkError::NotFound);
                }
                if target.contains(&0) {
                    return Err(WalkError::Invalid);
                }
                // Splice `target` in front of the unwalked remainder, which
                // is empty or starts at the `/` after the link's name (a
                // `link/` keeps its trailing slash on the target).
                if target.len() > pos {
                    return Err(WalkError::NameTooLong);
                }
                pos -= target.len();
                scratch[pos..pos + target.len()].copy_from_slice(target);
                // The link is resolved relative to its own directory (`n`
                // unchanged) or, if absolute, from the tenant root.
                if target[0] == b'/' {
                    n = 0;
                }
            }
        }
    }
    if n == 0 {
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
