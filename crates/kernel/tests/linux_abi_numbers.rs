//! Linux x86_64 ABI number conformance.
//!
//! The kernel spells syscall numbers and errno values as scattered
//! `const SYS_*` / `const E*` items plus the `syscall_policy` tables. A single
//! typo silently changes the Linux-visible ABI. This test checks every such
//! definition in `crates/kernel/src` and `crates/hal/src` against tables
//! generated from the Linux UAPI headers (`tests/data/*.txt`), and checks the
//! committed tables against `/usr/include` when the headers are installed.

use kernel::syscall_policy::{
    Abi, DENIED_SYSCALLS, OBSOLETE_SYSCALLS, PLANNED_SYSCALLS, SUPPORTED,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SYSCALLS: &str = include_str!("data/linux_x86_64_syscalls.txt");
const ERRNO: &str = include_str!("data/linux_errno.txt");

fn table(src: &str) -> BTreeMap<String, i64> {
    src.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let mut it = l.split_whitespace();
            let name = it.next().unwrap().to_string();
            let v = it.next().unwrap();
            (
                name,
                v.parse().unwrap_or_else(|_| panic!("bad value in {l}")),
            )
        })
        .collect()
}

/// Errno aliases (`EWOULDBLOCK`, `EDEADLOCK`) are defined in terms of another
/// name in the headers, so the generator only keeps numeric ones. Add them.
fn errno_table() -> BTreeMap<String, i64> {
    let mut t = table(ERRNO);
    t.insert("EWOULDBLOCK".into(), t["EAGAIN"]);
    t.insert("EDEADLOCK".into(), t["EDEADLK"]);
    t
}

fn by_number(t: &BTreeMap<String, i64>) -> BTreeMap<i64, &str> {
    t.iter().map(|(k, v)| (*v, k.as_str())).collect()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `(file:line, NAME, value)` for every `const NAME: <int> = <literal>;`.
fn int_consts() -> Vec<(String, String, i64)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    rust_files(&root.join("src"), &mut files);
    rust_files(&root.join("../hal/src"), &mut files);
    let mut out = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        for (i, line) in text.lines().enumerate() {
            let Some(pos) = line.find("const ") else {
                continue;
            };
            let rest = &line[pos + 6..];
            let Some((name, rest)) = rest.split_once(':') else {
                continue;
            };
            let Some((ty, rest)) = rest.split_once('=') else {
                continue;
            };
            let ty = ty.trim();
            if !matches!(
                ty,
                "i32" | "i64" | "u32" | "u64" | "isize" | "usize" | "u16"
            ) {
                continue;
            }
            let Some(lit) = rest.trim().strip_suffix(';') else {
                continue;
            };
            let lit = lit.trim().replace('_', "");
            let v = if let Some(h) = lit.strip_prefix("0x") {
                i64::from_str_radix(h, 16).ok()
            } else {
                lit.parse::<i64>().ok()
            };
            if let Some(v) = v {
                out.push((
                    format!("{}:{}", f.display(), i + 1),
                    name.trim().to_string(),
                    v,
                ));
            }
        }
    }
    out
}

#[test]
fn every_named_syscall_constant_matches_linux() {
    let sys = table(SYSCALLS);
    let mut checked = 0;
    let mut bad = Vec::new();
    for (at, name, v) in int_consts() {
        let Some(n) = name.strip_prefix("SYS_") else {
            continue;
        };
        let Some(&want) = sys.get(&n.to_ascii_lowercase()) else {
            continue;
        };
        checked += 1;
        if v != want {
            bad.push(format!("{at}: {name} = {v}, Linux x86_64 = {want}"));
        }
    }
    assert!(bad.is_empty(), "syscall number drift:\n{}", bad.join("\n"));
    assert!(checked > 100, "scanner found only {checked} SYS_ constants");
}

#[test]
fn every_named_errno_constant_matches_linux() {
    let errno = errno_table();
    let mut checked = 0;
    let mut bad = Vec::new();
    for (at, name, v) in int_consts() {
        let Some(&want) = errno.get(&name) else {
            continue;
        };
        checked += 1;
        // Both positive errno and pre-negated return values are used.
        if v != want && v != -want {
            bad.push(format!("{at}: {name} = {v}, Linux = {want}"));
        }
    }
    assert!(bad.is_empty(), "errno drift:\n{}", bad.join("\n"));
    assert!(checked > 30, "scanner found only {checked} errno constants");
}

#[test]
fn syscall_policy_tables_name_linux_numbers() {
    let sys = table(SYSCALLS);
    let names = by_number(&sys);
    let mut bad = Vec::new();
    for s in SUPPORTED {
        if sys.get(s.name) != Some(&(s.nr as i64)) {
            bad.push(format!(
                "SUPPORTED {} {:?}: Linux has {:?}",
                s.nr,
                s.name,
                names.get(&(s.nr as i64))
            ));
        }
        if let Abi::Legacy { modern } = s.abi {
            if !sys.contains_key(modern) {
                bad.push(format!(
                    "SUPPORTED {}: legacy target {modern:?} is not a Linux syscall",
                    s.name
                ));
            }
        }
    }
    for &(nr, name) in PLANNED_SYSCALLS {
        if sys.get(name) != Some(&(nr as i64)) {
            bad.push(format!(
                "PLANNED {nr} {name:?}: Linux has {:?}",
                names.get(&(nr as i64))
            ));
        }
    }
    for &nr in DENIED_SYSCALLS.iter().chain(OBSOLETE_SYSCALLS) {
        if !names.contains_key(&(nr as i64)) {
            bad.push(format!(
                "denied/obsolete {nr} is not a Linux x86_64 syscall"
            ));
        }
    }
    assert!(bad.is_empty(), "syscall policy drift:\n{}", bad.join("\n"));
}

#[test]
fn errno_table_is_injective_and_in_kernel_range() {
    let t = table(ERRNO);
    let inv = by_number(&t);
    assert_eq!(
        inv.len(),
        t.len(),
        "duplicate errno numbers in generated table"
    );
    assert!(t.values().all(|&v| (1..4096).contains(&v)));
    assert_eq!(t["EPERM"], 1);
    assert_eq!(t["ENOSYS"], 38);
    assert_eq!(t["EHWPOISON"], 133);
}

/// Every committed entry must agree with the installed headers. Newer headers
/// may add names (e.g. a later errno); those are not ABI drift for us.
#[test]
fn committed_tables_match_installed_linux_headers() {
    let parse = |paths: &[&str], prefix: &str| -> Option<BTreeMap<String, i64>> {
        let mut m = BTreeMap::new();
        for p in paths {
            let text = std::fs::read_to_string(p).ok()?;
            for l in text.lines() {
                let mut it = l.split_whitespace();
                if it.next() != Some("#define") {
                    continue;
                }
                let (Some(n), Some(v)) = (it.next(), it.next()) else {
                    continue;
                };
                let Some(n) = n.strip_prefix(prefix).map(|_| n) else {
                    continue;
                };
                if let Ok(v) = v.parse() {
                    m.insert(n.trim_start_matches("__NR_").to_string(), v);
                }
            }
        }
        Some(m)
    };
    if let Some(h) = parse(&["/usr/include/asm/unistd_64.h"], "__NR_") {
        assert_subset(&table(SYSCALLS), &h, "linux_x86_64_syscalls.txt");
    }
    if let Some(h) = parse(
        &[
            "/usr/include/asm-generic/errno-base.h",
            "/usr/include/asm-generic/errno.h",
        ],
        "E",
    ) {
        assert_subset(&table(ERRNO), &h, "linux_errno.txt");
    }
}

fn assert_subset(committed: &BTreeMap<String, i64>, headers: &BTreeMap<String, i64>, file: &str) {
    let bad: Vec<_> = committed
        .iter()
        .filter(|(k, v)| headers.get(*k) != Some(v))
        .map(|(k, v)| format!("{k}={v} headers={:?}", headers.get(k)))
        .collect();
    assert!(
        bad.is_empty(),
        "tests/data/{file} disagrees with headers: {bad:?}"
    );
}
