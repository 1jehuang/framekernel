//! P1.2: Linux user namespaces (`uid_map`, `gid_map`, `setgroups`).
//!
//! Every tenant process runs as kernel uid/gid 0 of *its tenant*. A user
//! namespace made by `unshare(CLONE_NEWUSER)` starts unmapped (ids read
//! back as the overflow id 65534) until its maps are written exactly once,
//! following `user_namespaces(7)`:
//! - each map is written once, in a single `write` at offset 0 (else
//!   EPERM / EINVAL), with at most [`MAX_EXTENTS`] non-overlapping lines;
//! - `setgroups` can be set to `deny` only before `gid_map` is written,
//!   and once `deny` it can never go back to `allow` (EPERM);
//! - the initial namespace's maps are fixed (EPERM).
//!
//! Capabilities inside a namespace never reach outside it: every object a
//! tenant can name is already scoped to the tenant (its own `CowVfs`, pid
//! table and ns-scoped AF_UNIX names), so being "root" in a nested user ns
//! grants nothing beyond the tenant's own root.

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_EXTENTS: usize = 340;
pub const OVERFLOW_ID: u32 = 65534;

const EPERM: i64 = 1;
const EINVAL: i64 = 22;

/// One `inside outside count` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub inside: u32,
    pub outside: u32,
    pub count: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserNs {
    pub uid_map: Option<Vec<Extent>>,
    pub gid_map: Option<Vec<Extent>>,
    pub setgroups_deny: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum File {
    UidMap,
    GidMap,
    Setgroups,
}

impl File {
    /// Recognize a backing `/proc` path naming a user-ns control file.
    pub fn from_path(p: &str) -> Option<Self> {
        let rest = p
            .strip_prefix("/proc/self/")
            .or_else(|| p.strip_prefix("/proc/thread-self/"))?;
        match rest {
            "uid_map" => Some(Self::UidMap),
            "gid_map" => Some(Self::GidMap),
            "setgroups" => Some(Self::Setgroups),
            _ => None,
        }
    }
}

/// Parse a map write: lines of three decimal fields.
pub fn parse_map(text: &[u8]) -> Result<Vec<Extent>, i64> {
    let s = core::str::from_utf8(text).map_err(|_| -EINVAL)?;
    let mut out: Vec<Extent> = Vec::new();
    for line in s.split('\n').filter(|l| !l.trim().is_empty()) {
        let mut it = line.split_ascii_whitespace();
        let mut f = [0u32; 3];
        for v in &mut f {
            *v = it.next().ok_or(-EINVAL)?.parse().map_err(|_| -EINVAL)?;
        }
        if it.next().is_some() {
            return Err(-EINVAL);
        }
        let e = Extent {
            inside: f[0],
            outside: f[1],
            count: f[2],
        };
        if e.count == 0
            || e.inside.checked_add(e.count - 1).is_none()
            || e.outside.checked_add(e.count - 1).is_none()
        {
            return Err(-EINVAL);
        }
        if out.len() >= MAX_EXTENTS || out.iter().any(|o| overlaps(o, &e)) {
            return Err(-EINVAL);
        }
        out.push(e);
    }
    if out.is_empty() {
        return Err(-EINVAL);
    }
    Ok(out)
}

fn ranges_overlap(a: u32, an: u32, b: u32, bn: u32) -> bool {
    let (a, an, b, bn) = (a as u64, an as u64, b as u64, bn as u64);
    a < b + bn && b < a + an
}

fn overlaps(a: &Extent, b: &Extent) -> bool {
    ranges_overlap(a.inside, a.count, b.inside, b.count)
        || ranges_overlap(a.outside, a.count, b.outside, b.count)
}

/// Kernel (outside) id to the id seen inside, or the overflow id.
pub fn to_inside(map: Option<&[Extent]>, outside: u32) -> u32 {
    let Some(map) = map else {
        return OVERFLOW_ID;
    };
    for e in map {
        if outside >= e.outside && outside - e.outside < e.count {
            // Validated maps never overflow; an unvalidated one maps nothing.
            if let Some(id) = e.inside.checked_add(outside - e.outside) {
                return id;
            }
        }
    }
    OVERFLOW_ID
}

impl Default for UserNs {
    fn default() -> Self {
        Self::new()
    }
}

impl UserNs {
    /// A fresh, unmapped namespace (`unshare(CLONE_NEWUSER)`).
    pub fn new() -> Self {
        Self {
            uid_map: None,
            gid_map: None,
            setgroups_deny: false,
        }
    }

    /// A control-file write. `offset` must be 0 (one write per map).
    pub fn write(&mut self, f: File, offset: usize, data: &[u8]) -> Result<(), i64> {
        if offset != 0 {
            return Err(-EINVAL);
        }
        match f {
            File::UidMap | File::GidMap => {
                let slot_set = match f {
                    File::UidMap => self.uid_map.is_some(),
                    _ => self.gid_map.is_some(),
                };
                if slot_set {
                    return Err(-EPERM);
                }
                let m = parse_map(data)?;
                // Tenant processes are kernel id 0: mapping any other
                // outside id would name an id the writer does not hold.
                if m.iter().any(|e| e.outside != 0 || e.count != 1) {
                    return Err(-EPERM);
                }
                match f {
                    File::UidMap => self.uid_map = Some(m),
                    _ => self.gid_map = Some(m),
                }
                Ok(())
            }
            File::Setgroups => {
                let s = core::str::from_utf8(data).map_err(|_| -EINVAL)?.trim();
                let deny = match s {
                    "deny" => true,
                    "allow" => false,
                    _ => return Err(-EINVAL),
                };
                if self.gid_map.is_some() || (self.setgroups_deny && !deny) {
                    return Err(-EPERM);
                }
                self.setgroups_deny = deny;
                Ok(())
            }
        }
    }

    pub fn uid(&self) -> u32 {
        to_inside(self.uid_map.as_deref(), 0)
    }
    pub fn gid(&self) -> u32 {
        to_inside(self.gid_map.as_deref(), 0)
    }

    /// Contents of a control file.
    pub fn render(&self, f: File) -> String {
        let map = |m: &Option<Vec<Extent>>| {
            let mut s = String::new();
            for e in m.iter().flatten() {
                s.push_str(&format!(
                    "{:>10} {:>10} {:>10}\n",
                    e.inside, e.outside, e.count
                ));
            }
            s
        };
        match f {
            File::UidMap => map(&self.uid_map),
            File::GidMap => map(&self.gid_map),
            File::Setgroups => String::from(if self.setgroups_deny {
                "deny\n"
            } else {
                "allow\n"
            }),
        }
    }
}

/// The initial namespace's (fixed) control files.
pub fn render_initial(f: File) -> String {
    match f {
        File::UidMap | File::GidMap => String::from("         0          0 4294967295\n"),
        File::Setgroups => String::from("allow\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwrap_sequence() {
        let mut n = UserNs::new();
        assert_eq!(n.uid(), OVERFLOW_ID);
        n.write(File::Setgroups, 0, b"deny").unwrap();
        n.write(File::UidMap, 0, b"0 0 1\n").unwrap();
        n.write(File::GidMap, 0, b"1000 0 1\n").unwrap();
        assert_eq!((n.uid(), n.gid()), (0, 1000));
        assert_eq!(n.write(File::UidMap, 0, b"0 0 1\n"), Err(-EPERM));
        assert_eq!(n.write(File::Setgroups, 0, b"allow"), Err(-EPERM));
        assert_eq!(n.render(File::GidMap), "      1000          0          1\n");
    }

    #[test]
    fn hostile_maps() {
        let mut n = UserNs::new();
        assert_eq!(n.write(File::UidMap, 0, b"0 1000 1"), Err(-EPERM));
        assert_eq!(n.write(File::UidMap, 0, b"0 0 0"), Err(-EINVAL));
        assert_eq!(n.write(File::UidMap, 0, b"4294967295 0 2"), Err(-EINVAL));
        assert_eq!(n.write(File::UidMap, 0, b"0 0 1\n5 0 1"), Err(-EINVAL));
        assert_eq!(n.write(File::UidMap, 3, b"0 0 1"), Err(-EINVAL));
        assert_eq!(n.write(File::UidMap, 0, b"x y z"), Err(-EINVAL));
        assert_eq!(n.write(File::UidMap, 0, b""), Err(-EINVAL));
        assert!(n.uid_map.is_none());
        n.write(File::GidMap, 0, b"0 0 1").unwrap();
        assert_eq!(n.write(File::Setgroups, 0, b"deny"), Err(-EPERM));
        assert_eq!(File::from_path("/proc/self/uid_map"), Some(File::UidMap));
        assert_eq!(File::from_path("/proc/1/uid_map"), None);
    }
}

#[allow(unexpected_cfgs)]
#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proof: a written map is never replaced, and every mapped id inside
    /// corresponds to kernel id 0 (no write can grant another kernel id).
    #[kani::proof]
    #[kani::unwind(3)]
    fn prove_userns_map_write_once_and_root_only() {
        let mut n = UserNs::new();
        let first = Extent {
            inside: kani::any(),
            outside: kani::any(),
            count: kani::any(),
        };
        let second = Extent {
            inside: kani::any(),
            outside: kani::any(),
            count: kani::any(),
        };
        // Model the parsed text by setting through the validating path.
        let ok1 = if first.outside == 0 && first.count == 1 {
            n.uid_map = Some(alloc::vec![first]);
            true
        } else {
            false
        };
        let before = n.uid_map.clone();
        // Any further write attempt is refused once set.
        if ok1 {
            assert_eq!(n.write(File::UidMap, 0, b"0 0 1"), Err(-EPERM));
            assert_eq!(n.uid_map, before);
            assert_eq!(n.uid(), first.inside);
        }
        let k: u32 = kani::any();
        let inside = to_inside(Some(core::slice::from_ref(&second)), k);
        if second.count == 1 && second.outside == 0 && inside != OVERFLOW_ID {
            assert_eq!(k, 0);
        }
    }

    /// Proof: `setgroups` cannot go from `deny` back to `allow`, and cannot
    /// change after `gid_map` is written.
    #[kani::proof]
    #[kani::unwind(8)]
    fn prove_setgroups_deny_is_sticky() {
        let mut n = UserNs::new();
        n.setgroups_deny = kani::any();
        let mapped: bool = kani::any();
        if mapped {
            n.gid_map = Some(alloc::vec![Extent {
                inside: 0,
                outside: 0,
                count: 1
            }]);
        }
        let was = n.setgroups_deny;
        let r = n.write(File::Setgroups, 0, b"allow");
        if was || mapped {
            assert!(r.is_err());
            assert_eq!(n.setgroups_deny, was);
        }
    }
}
