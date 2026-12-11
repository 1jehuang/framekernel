#!/usr/bin/env python3
"""Static no-panic lint for the syscall / exec paths (userspace-reachable code).

Bans, outside #[cfg(test)] / #[cfg(kani)] items and comments:
  unwrap   `.unwrap()`
  expect   `.expect(`
  panic    `panic!` `unreachable!` `todo!` `unimplemented!` `assert!` `assert_eq!` `assert_ne!`
  index    `x[expr]` with a non-literal index (slice/array indexing can panic)

Existing sites are frozen per (file, kind) in scripts/syscall-panic-allowlist.txt
with a justification. The gate fails when a count goes UP (new site) or DOWN
(stale entries warn; `--update` ratchets the allowlist down). `--selftest` runs mutants: it injects
each banned construct into a scanned file and requires the lint to fail.

usage: scripts/lint-syscall-panics.py [--root DIR] [--selftest] [--update]
"""
import os, re, sys, tempfile, shutil, subprocess

SCAN = ["crates/kernel/src/linux_abi.rs", "crates/kernel/src/linux_abi", "crates/kernel/src/elf.rs", "crates/kernel/src/elf_check.rs"]
ALLOW = "scripts/syscall-panic-allowlist.txt"
KINDS = {
    "unwrap": re.compile(r"\.unwrap\(\)"),
    "expect": re.compile(r"\.expect\("),
    "panic": re.compile(r"\b(?:panic|unreachable|todo|unimplemented|assert|assert_eq|assert_ne)!"),
    # identifier/`)`/`]` immediately followed by `[` whose content is not a
    # plain integer literal and not a range-free type position like `[u8; N]`.
    "index": re.compile(r"(?<=[\w\)\]])\[(?!\s*\d+\s*\])(?![^\]]*;)[^\]\n]+\]"),
}


TEST_MOD = re.compile(r"#\[cfg\(test\)\]\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;")


def test_only_children(root, f):
    """Files of out-of-line `#[cfg(test)] mod name;` items declared in `f`."""
    src = open(os.path.join(root, f), encoding="utf-8").read()
    base, name = os.path.split(f)
    stem = base if name in ("mod.rs", "lib.rs", "main.rs") else os.path.join(base, name[:-3])
    for m in TEST_MOD.finditer(src):
        for c in (os.path.join(stem, m.group(1) + ".rs"), os.path.join(stem, m.group(1), "mod.rs")):
            yield os.path.normpath(c)


def all_files(root):
    for s in SCAN:
        p = os.path.join(root, s)
        if os.path.isfile(p):
            yield s
        else:
            for d, _, fs in os.walk(p):
                for f in sorted(fs):
                    if f.endswith(".rs"):
                        yield os.path.relpath(os.path.join(d, f), root)


def files(root):
    """Scanned files, minus test-only module files (compiled only under test)."""
    fs = list(all_files(root))
    skip = {c for f in fs for c in test_only_children(root, f)}
    # A test-only module's own children are test-only too.
    while True:
        more = {c for f in fs if f in skip for c in test_only_children(root, f)} - skip
        more |= {f for f in fs if f not in skip and any(f.startswith(d[:-3] + os.sep) for d in skip)}
        if not more:
            break
        skip |= more
    return [f for f in fs if os.path.normpath(f) not in skip]


def strip(src):
    """Drop comments, string/char literals, and #[cfg(test|kani)] items."""
    out, i, n = [], 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2)
            i = n if j < 0 else j + 2
        elif src[i] == '"' or src.startswith('r"', i) or src.startswith('r#"', i):
            if src[i] == "r":
                hashes = 1 if src[i + 1] == "#" else 0
                end = '"' + "#" * hashes
                j = src.find(end, i + 2 + hashes)
                i = n if j < 0 else j + len(end)
            else:
                j = i + 1
                while j < n and src[j] != '"':
                    j += 2 if src[j] == "\\" else 1
                i = j + 1
            out.append('""')
        elif src[i] == "'" and re.match(r"'(\\.|[^\\'])'", src[i:i + 4] if src[i + 1] != "\\" else src[i:i + 12]):
            m = re.match(r"'(\\[^']*|[^\\'])'", src[i:])
            i += len(m.group(0)) if m else 1
            out.append("' '")
        else:
            out.append(src[i])
            i += 1
    s = "".join(out)
    # Verus ghost attributes (specs are never executed): drop by bracket matching.
    while True:
        k = s.find("#[cfg_attr(verus_keep_ghost")
        if k < 0:
            break
        depth, j = 0, k + 1
        while j < len(s):
            depth += {"[": 1, "]": -1}.get(s[j], 0)
            if depth == 0:
                break
            j += 1
        s = s[:k] + s[j + 1:]
    # `const _: () = { assert!(..) };` is evaluated at compile time, never at runtime.
    s = re.sub(r"const _: \(\) = ", "#[cfg(test)] const _X: () = ", s)
    # remove #[cfg(test)] / #[cfg(kani)] / #[test] / #[kani::proof] items by brace matching
    pat = re.compile(r"#\[(?:cfg\((?:test|kani|verus_keep_ghost|any\(test[^\]]*)\)|test|kani::proof)\]")
    while True:
        m = pat.search(s)
        if not m:
            return s
        b = s.find("{", m.end())
        semi = s.find(";", m.end())
        if b < 0 or (0 <= semi < b):
            s = s[:m.start()] + s[(semi + 1 if semi >= 0 else len(s)):]
            continue
        depth, j = 0, b
        while j < len(s):
            if s[j] == "{":
                depth += 1
            elif s[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        s = s[:m.start()] + s[j + 1:]


def count(root):
    res = {}
    for f in files(root):
        body = strip(open(os.path.join(root, f), encoding="utf-8").read())
        for k, r in KINDS.items():
            c = len(r.findall(body))
            if c:
                res[(f, k)] = c
    return res


def load_allow(root):
    allow = {}
    p = os.path.join(root, ALLOW)
    for ln in open(p, encoding="utf-8"):
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        f, k, c, why = (x.strip() for x in ln.split("|", 3))
        if not why:
            sys.exit(f"{ALLOW}: missing justification for {f}|{k}")
        allow[(f, k)] = (int(c), why)
    return allow


def check(root, quiet=False):
    got, allow, bad = count(root), load_allow(root), []
    for key in sorted(set(got) | set(allow)):
        g, (a, _) = got.get(key, 0), allow.get(key, (0, ""))
        if g > a:
            bad.append(f"NEW  {key[0]} {key[1]}: {g} > allowed {a} (return an errno instead, or justify in {ALLOW})")
        elif g < a:
            # Not fatal: another worker's fix must not break this gate.
            # Ratchet with `--update` (keeps justifications).
            print(f"stale {key[0]} {key[1]}: {g} < allowed {a} (run --update to ratchet down)")
    if not quiet:
        for b in bad:
            print(b)
        tot = sum(got.values())
        print(f"[no-panic-lint] {len(list(files(root)))} files, {tot} allowlisted sites, {'FAIL' if bad else 'ok'}")
    return not bad


MUTANTS = [
    ("unwrap", "crates/kernel/src/elf.rs", "fn read_n<", "fn _m() { let _ = Some(1).unwrap(); }\nfn read_n<"),
    ("expect", "crates/kernel/src/linux_abi/argcheck.rs", "pub const UIO_MAXIOV", "fn _m() { let _ = Some(1).expect(\"x\"); }\npub const UIO_MAXIOV"),
    ("panic", "crates/kernel/src/linux_abi/argcheck.rs", "pub const UIO_MAXIOV", "fn _m() { unreachable!() }\npub const UIO_MAXIOV"),
    ("index", "crates/kernel/src/elf.rs", "fn read_n<", "fn _m(v: &[u8], i: usize) -> u8 { v[i] }\nfn read_n<"),
    # Revert mutants: each restores a panicking site removed by 45a02958.
    ("revert-epoll-fd-index", "crates/kernel/src/linux_abi/tasks/live_snapshot/image_io.rs",
     "fds.get(usize::try_from(i.fd).ok()?)?", "fds[i.fd as usize]"),
    ("revert-pair-side-index", "crates/kernel/src/linux_abi/tasks/live_snapshot/image_io.rs",
     "pair.get(usize::try_from(y).ok()?)?", "pair[y as usize]"),
    ("revert-heap-page-unreachable", "crates/kernel/src/linux_abi/tasks/live_snapshot/image_io.rs",
     ".map_err(|_| -ENOMEM)", ".unwrap_or_else(|_| unreachable!())"),
    ("revert-session-store-expect", "crates/kernel/src/linux_abi/tasks/live_snapshot.rs",
     "let Some(store) = s.life.snapshots.clone() else {", "let store = s.life.snapshots.clone().expect(\"x\"); if false {"),
    ("revert-pipe-wake-direct-index", "crates/kernel/src/linux_abi/pipe_wake.rs",
     "cpu_slot(&NONEMPTY, hal::percpu::cpu_id())", "NONEMPTY[hal::percpu::cpu_id()]"),
    ("revert-census-assert", "crates/kernel/src/linux_abi/tasks/live_snapshot/retained_probe.rs",
     "            self.exhausted = true;", "            assert!(false);"),
    ("revert-at-random-slice", "crates/kernel/src/elf.rs",
     "    let lo = draw();", "    let mut b = [0u8; 16]; let k = 8; b[..k].fill(0);\n    let lo = draw();"),
]


def selftest(root):
    if not check(root, quiet=True):
        sys.exit("[no-panic-lint] selftest: baseline does not pass")
    ok = True
    for name, f, anchor, new in MUTANTS:
        with tempfile.TemporaryDirectory() as t:
            for s in SCAN + [ALLOW]:
                src, dst = os.path.join(root, s), os.path.join(t, s)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                (shutil.copytree if os.path.isdir(src) else shutil.copy)(src, dst)
            p = os.path.join(t, f)
            s = open(p).read()
            assert anchor in s, (name, anchor)
            open(p, "w").write(s.replace(anchor, new, 1))
            killed = not check(t, quiet=True)
            print(f"[no-panic-lint] mutant {name}: {'KILLED' if killed else 'SURVIVED'}")
            ok &= killed
    # a test-only unwrap must NOT be flagged
    with tempfile.TemporaryDirectory() as t:
        for s in SCAN + [ALLOW]:
            src, dst = os.path.join(root, s), os.path.join(t, s)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            (shutil.copytree if os.path.isdir(src) else shutil.copy)(src, dst)
        p = os.path.join(t, "crates/kernel/src/linux_abi/argcheck.rs")
        open(p, "a").write("\n#[cfg(test)]\nmod m { fn f() { Some(1).unwrap(); let v=[1]; let i=0; v[i]; } }\n")
        ok_t = check(t, quiet=True)
        print(f"[no-panic-lint] cfg(test) exemption: {'ok' if ok_t else 'WRONGLY FLAGGED'}")
        ok &= ok_t
    # an out-of-line test module losing its `#[cfg(test)]` must be scanned again
    with tempfile.TemporaryDirectory() as t:
        for s in SCAN + [ALLOW]:
            src, dst = os.path.join(root, s), os.path.join(t, s)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            (shutil.copytree if os.path.isdir(src) else shutil.copy)(src, dst)
        p = os.path.join(t, "crates/kernel/src/linux_abi.rs")
        src = open(p).read()
        assert "#[cfg(test)]\nmod errno_tests;" in src
        open(p, "w").write(src.replace("#[cfg(test)]\nmod errno_tests;", "mod errno_tests;", 1))
        killed = not check(t, quiet=True)
        print(f"[no-panic-lint] mutant test-mod-cfg-dropped: {'KILLED' if killed else 'SURVIVED'}")
        ok &= killed
    sys.exit(0 if ok else 1)


def update(root):
    old = load_allow(root) if os.path.exists(os.path.join(root, ALLOW)) else {}
    got = count(root)
    with open(os.path.join(root, ALLOW), "w") as w:
        w.write("# file | kind | count | justification  (scripts/lint-syscall-panics.py)\n")
        for (f, k), c in sorted(got.items()):
            why = old.get((f, k), (0, "TODO justify"))[1]
            w.write(f"{f} | {k} | {c} | {why}\n")


if __name__ == "__main__":
    a = sys.argv[1:]
    root = a[a.index("--root") + 1] if "--root" in a else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    if "--update" in a:
        update(root)
    elif "--selftest" in a:
        selftest(root)
    else:
        sys.exit(0 if check(root) else 1)
