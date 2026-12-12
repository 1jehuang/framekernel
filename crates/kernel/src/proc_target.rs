//! Who a `/proc/<who>/...` path names, and the one access rule for every
//! per-process proc file (`stat`, `status`, `comm`, `maps`, `statm`, `fd/`,
//! the `fd/N` magic links): a process reads only its own entries, named
//! as `self`, `thread-self` or its own pid **as seen in its pid
//! namespace** (vpid). Any other pid (another process, another tenant,
//! another namespace's pid that happens to collide) names nothing.
//! Verus-verified in place (crate root `crates/kernel/verus/proc_target.rs`).
//!
//! No per-process file exposes `environ`, `cmdline`, `auxv`, `mem` or
//! `exe` of any process: those paths name nothing (ENOENT), so env/argv
//! secrets never cross a process, let alone a tenant (host fuzz
//! `linux_abi::procself::tests::proc_pid_files_never_cross_processes`).

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// A parsed `<who>` component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// `self` or `thread-self`.
    SelfLink,
    /// A decimal pid.
    Pid(i64),
    /// Anything else.
    Bad,
}

/// The access rule: the reader with namespace pid `me` may open `w`.
pub open spec fn may_open_spec(w: Who, me: i64) -> bool {
    match w {
        Who::SelfLink => true,
        Who::Pid(n) => n == me,
        Who::Bad => false,
    }
}

} // verus!

#[cfg(not(verus_keep_ghost))]
/// A parsed `<who>` component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    /// `self` or `thread-self`.
    SelfLink,
    /// A decimal pid.
    Pid(i64),
    /// Anything else.
    Bad,
}

/// May the process whose namespace pid is `me` open `/proc/<w>/...`?
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == may_open_spec(w, me),
        r ==> (w == Who::SelfLink || w == Who::Pid(me)),
))]
pub fn may_open(w: Who, me: i64) -> bool {
    match w {
        Who::SelfLink => true,  // exec
        Who::Pid(n) => n == me, // exec
        Who::Bad => false,      // exec
    }
}

/// Parse `<who>`: `self`, `thread-self`, or plain decimal digits.
pub fn parse_who(s: &str) -> Who {
    if s == "self" || s == "thread-self" {
        Who::SelfLink
    } else if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse().map_or(Who::Bad, Who::Pid)
    } else {
        Who::Bad
    }
}

/// `/proc/<who>/<rest>` → `rest` when the reader (namespace pid `me`) may
/// open it, else `None`.
pub fn own_entry(p: &str, me: i64) -> Option<&str> {
    let (who, rest) = p.strip_prefix("/proc/")?.split_once('/')?;
    own_component(who, me).then_some(rest)
}

fn own_component(who: &str, me: i64) -> bool {
    authorize_component(who.as_bytes(), parse_who(who), me)
}

/// Even if parsing maps a zero-padded alias to the reader's pid, the raw
/// name must veto access. The proof does not assume parser correctness.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(r =>
    ensures
        r == (raw@.len() > 0 && raw@[0] != 48 && may_open_spec(parsed, me)),
))]
fn authorize_component(raw: &[u8], parsed: Who, me: i64) -> bool {
    if raw.is_empty() || raw[0] == b'0' {
        return false;
    }
    may_open(parsed, me)
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(4)]
fn prove_two_digit_proc_component_authority() {
    let tens: u8 = kani::any();
    let units: u8 = kani::any();
    kani::assume(tens < 10 && units < 10);
    let me: i64 = kani::any();
    let digits = [b'0' + tens, b'0' + units];
    let actual = own_component(core::str::from_utf8(&digits).unwrap(), me);
    let authorized = tens != 0 && me == i64::from(tens * 10 + units);
    assert_eq!(actual, authorized);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_byte_component_matches_canonical_task_name() {
        let mut path = *b"/proc/00/maps";
        for a in u8::MIN..=u8::MAX {
            for b in u8::MIN..=u8::MAX {
                path[6] = a;
                path[7] = b;
                let Ok(p) = core::str::from_utf8(&path) else {
                    continue;
                };
                // Slash is a component separator, not part of a task name.
                if a == b'/' || b == b'/' {
                    continue;
                }
                let numeric = a.is_ascii_digit() && b.is_ascii_digit();
                let candidate = if numeric {
                    i64::from((a - b'0') * 10 + b - b'0')
                } else {
                    17
                };
                let expected = (numeric && a != b'0').then_some("maps");
                assert_eq!(own_entry(p, candidate), expected, "{p:?}");
                assert_eq!(own_entry(p, candidate + 1), None, "{p:?}");
            }
        }
    }

    #[test]
    fn only_own_namespace_pid() {
        assert_eq!(own_entry("/proc/self/stat", 7), Some("stat"));
        assert_eq!(own_entry("/proc/thread-self/fd/3", 7), Some("fd/3"));
        assert_eq!(own_entry("/proc/7/maps", 7), Some("maps"));
        assert_eq!(own_entry("/proc/8/maps", 7), None);
        assert_eq!(own_entry("/proc/+7/maps", 7), None);
        assert_eq!(own_entry("/proc/07/maps", 7), None);
        assert_eq!(own_entry("/proc/0007/fd/3", 7), None);
        assert_eq!(own_entry("/proc/0/stat", 0), None);
        assert_eq!(own_entry("/proc/07x/maps", 7), None);
        assert_eq!(own_entry("/proc/99999999999999999999/maps", 7), None);
        assert_eq!(own_entry("/proc/self", 7), None);
    }
}
