#!/usr/bin/env python3
"""Usercopy call-site completeness: no kernel path dereferences a user
address except through `hal::uaccess`.

The argument has four links, each checked mechanically here:

 K. Kernel crates cannot dereference anything. `crates/kernel` starts with
    `#![forbid(unsafe_code)]` (which no inner `allow` can weaken), contains
    no `unsafe` token outside comments/strings, and its only path dependency
    is `hal`. So every memory access the kernel makes on an address it holds
    as an integer (a syscall argument) is performed by a safe HAL function.
 S. The only instructions that touch user memory with SMAP open are the two
    `stac` windows in `uaccess::instruction_copy::{from_user,to_user}`;
    `stac` appears nowhere else in any kernel-image crate (boot-uefi,
    boot-bios, hal). Under SMAP every other supervisor load/store to a user
    page faults; this link plus the SMAP proofs (usercopy_ac) cover that.
 C. Those two (unsafe, `pub(super)`) entry points are called in production
    only from `copy_from_user` / `copy_to_user`, each time inside the `copy`
    closure handed to `copy_checked`, which runs it only after
    `validate_copy_span` (Verus: pt_core / uaccess_walk / usercopy_remap)
    accepted the whole span. `stray_read` and the remaining raw calls live
    only in `selftest`/`#[cfg(test)]`.
 R. Without SMAP, a raw HAL dereference of a caller-supplied integer could
    still reach user memory. Every exported safe HAL function (`pub fn` in a
    `pub mod`, i.e. callable from the kernel) that forms a pointer from an
    integer parameter inside an `unsafe` block is listed in
    scripts/uaccess-raw-deref-allowlist.txt with the domain that parameter is
    confined to (physical frame, MMIO, kernel stack). A new one fails until
    justified. Exported HAL functions with a parameter named like a user
    address (`user*`, `uaddr`, `uptr`) must not contain `unsafe` at all
    outside `uaccess.rs`.

`--selftest` applies each mutant to an in-memory copy of the sources and
requires the check to fail.
"""
import os
import re
import sys

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
ALLOW = os.path.join(ROOT, "scripts", "uaccess-raw-deref-allowlist.txt")
IMAGE_CRATES = ["crates/hal", "crates/boot-uefi", "crates/boot-bios"]
USER_NAME = re.compile(r"^(user\w*|uaddr\w*|uptr\w*|u_ptr)$")
PTR_FORM = re.compile(
    r"as\s+\*(const|mut)\b|phys::ptr\b|\bptr::<|\bp2v\s*\(|read_volatile|write_volatile|"
    r"from_raw_parts|\basm!|\bptr\s*::\s*(read|write)\b"
)


_STRIP = {}


def strip(src, keep_strings=False):
    key = (hash(src), len(src), keep_strings)
    if key not in _STRIP:
        _STRIP[key] = _strip(src, keep_strings)
    return _STRIP[key]


def _strip(src, keep_strings=False):
    """Blank comments (and string/char literals unless keep_strings), keeping
    line structure so offsets map back to lines."""
    out = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out.append(" " * (j - i))
            i = j
        elif src.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif src.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            out.append(re.sub(r"[^\n]", " ", src[i:j]))
            i = j
        elif c == "r" and re.match(r'r#*"', src[i:]) and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] == "_")):
            m = re.match(r'r(#*)"', src[i:])
            end = src.find('"' + m.group(1), i + len(m.group(0)))
            end = n if end < 0 else end + 1 + len(m.group(1))
            seg = src[i:end]
            out.append(seg if keep_strings else re.sub(r"[^\n]", " ", seg))
            i = end
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            seg = src[i:j + 1]
            out.append(seg if keep_strings else '"' + re.sub(r"[^\n]", " ", seg[1:-1]) + '"')
            i = j + 1
        elif c == "'" and re.match(r"'(\\.|[^\\'])'", src[i:i + 4]) or (c == "'" and re.match(r"'\\[xu]", src[i:])):
            m = re.match(r"'(\\u\{[0-9a-fA-F]+\}|\\x..|\\.|[^\\'])'", src[i:])
            if m:
                out.append(" " * len(m.group(0)))
                i += len(m.group(0))
            else:
                out.append(c)
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def match_brace(s, i):
    """s[i] == '{' (or '(' ); return index of the matching closer."""
    open_c = s[i]
    close_c = {"{": "}", "(": ")"}[open_c]
    depth = 0
    for j in range(i, len(s)):
        if s[j] == open_c:
            depth += 1
        elif s[j] == close_c:
            depth -= 1
            if depth == 0:
                return j
    return len(s) - 1


FN_RE = re.compile(r"(?P<vis>\bpub(\s*\([^)]*\))?\s+)?(?P<qual>(const\s+|async\s+|unsafe\s+|extern\s+\"[^\"]*\"\s+)*)fn\s+(?P<name>\w+)")


def functions(code):
    """Yield (name, vis, is_unsafe, params, body_start, body_end, fn_start)."""
    for m in FN_RE.finditer(code):
        p = code.find("(", m.end())
        if p < 0:
            continue
        pe = match_brace(code, p)
        b = pe
        while b < len(code) and code[b] not in "{;":
            b += 1
        if b >= len(code) or code[b] == ";":
            continue
        be = match_brace(code, b)
        vis = (m.group("vis") or "").strip().replace(" ", "")
        yield m.group("name"), vis, "unsafe" in m.group("qual"), code[p + 1:pe], b, be, m.start()


def test_ranges(code):
    """Spans covered by #[cfg(test)] items (mod or fn)."""
    spans = []
    for m in re.finditer(r"#\[cfg\(test\)\]", code):
        j = m.end()
        b = code.find("{", j)
        semi = code.find(";", j)
        if b < 0 or (0 <= semi < b):
            continue
        spans.append((m.start(), match_brace(code, b)))
    return spans


def line_of(code, off):
    return code.count("\n", 0, off) + 1


def read(files, rel):
    if rel in files:
        return files[rel]
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        files[rel] = f.read()
    return files[rel]


def rs_files(crate):
    out = []
    for d, _, fs in os.walk(os.path.join(ROOT, crate, "src")):
        for f in fs:
            if f.endswith(".rs"):
                out.append(os.path.relpath(os.path.join(d, f), ROOT))
    return sorted(out)


def pub_modules(files):
    lib = strip(read(files, "crates/hal/src/lib.rs"))
    return set(re.findall(r"^\s*pub\s+mod\s+(\w+)\s*;", lib, re.M))


def load_allow(text):
    allow = {}
    for ln in text.splitlines():
        ln = ln.split("#", 1)[0].strip()
        if not ln:
            continue
        key, _, why = ln.partition(" ")
        allow[key] = why.strip()
    return allow


def check(files=None, allow_text=None):
    files = {} if files is None else files
    errs = []

    # K: kernel crate.
    klib = read(files, "crates/kernel/src/lib.rs")
    head = re.match(r"(\s*#!\[[^\]]*\])*", strip(klib)).group(0)
    if not re.search(r"#!\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]", head):
        errs.append("K: crates/kernel/src/lib.rs crate attributes lack #![forbid(unsafe_code)]")
    for rel in rs_files("crates/kernel"):
        code = strip(read(files, rel))
        for m in re.finditer(r"\bunsafe\b", code):
            errs.append(f"K: {rel}:{line_of(code, m.start())}: `unsafe` in kernel crate")
    ktoml = read(files, "crates/kernel/Cargo.toml")
    deps = ktoml.split("[dependencies]", 1)[1].split("\n[", 1)[0] if "[dependencies]" in ktoml else ""
    for m in re.finditer(r"^\s*([\w-]+)\s*=\s*\{[^}]*\bpath\s*=", deps, re.M):
        if m.group(1) != "hal":
            errs.append(f"K: kernel depends on path crate {m.group(1)} (only hal may hold unsafe)")

    # S: stac only in the two instruction_copy wrappers.
    stac_fns = []
    for crate in IMAGE_CRATES:
        if not os.path.isdir(os.path.join(ROOT, crate)):
            continue
        for rel in rs_files(crate):
            raw = read(files, rel)
            code = strip(raw, keep_strings=True)
            fns = list(functions(code))
            tests = test_ranges(code)
            for m in re.finditer(r'"\s*stac\s*"|\bstac\s*[;"\\]', code):
                off = m.start()
                owner = [f for f in fns if f[4] < off < f[5]]
                name = owner[-1][0] if owner else "?"
                if any(a < off < b for a, b in tests):
                    continue
                if rel == "crates/hal/src/usercopy_ac.rs" and name == "parse" or (
                    rel == "crates/hal/src/usercopy_ac.rs" and "Insn::StacIfSmap" in code[off:off + 60]):
                    continue  # model parser pattern, not an executed instruction
                stac_fns.append((rel, name))
    want = {("crates/hal/src/uaccess.rs", "from_user"), ("crates/hal/src/uaccess.rs", "to_user")}
    for site in stac_fns:
        if site not in want:
            errs.append(f"S: stac outside instruction_copy wrappers: {site[0]}::{site[1]}")
    if sorted(stac_fns) != sorted(want):
        errs.append(f"S: expected exactly one stac in each of from_user/to_user, got {sorted(stac_fns)}")

    # C: production callers of instruction_copy.
    ua = "crates/hal/src/uaccess.rs"
    code = strip(read(files, ua))
    fns = list(functions(code))
    tests = test_ranges(code)
    seen = set()
    for m in re.finditer(r"\binstruction_copy::(from_user|to_user|stray_read)\s*\(", code):
        off = m.start()
        if any(a < off < b for a, b in tests):
            continue
        owner = [f for f in fns if f[4] < off < f[5]]
        name = owner[0][0] if owner else "?"  # outermost enclosing fn
        callee = m.group(1)
        if name == "selftest":
            continue
        if callee == "stray_read" or (name, callee) not in {("copy_from_user", "from_user"), ("copy_to_user", "to_user")}:
            errs.append(f"C: {ua}:{line_of(code, off)}: instruction_copy::{callee} called from {name}")
            continue
        seen.add(callee)
        body = code[owner[0][4]:owner[0][5]]
        rel_off = off - owner[0][4]
        if callee == "from_user":
            # must be lexically inside a copy_checked( ... ) argument list
            ok = False
            for cm in re.finditer(r"\bcopy_checked\s*\(", body):
                p = cm.end() - 1
                if p < rel_off < match_brace(body, p):
                    ok = True
            if not ok:
                errs.append(f"C: {ua}:{line_of(code, off)}: from_user not inside copy_checked(...)")
        else:
            lm = None
            for lm_ in re.finditer(r"\blet\s+(\w+)\s*=\s*\|\|\s*\{", body):
                if lm_.start() < rel_off < match_brace(body, lm_.end() - 1):
                    lm = lm_
            if not lm:
                errs.append(f"C: {ua}:{line_of(code, off)}: to_user not inside a named copy closure")
                continue
            var = lm.group(1)
            rest = body[match_brace(body, lm.end() - 1):]
            uses = [u.start() for u in re.finditer(rf"\b{var}\b", rest)]
            if not uses:
                errs.append(f"C: copy closure `{var}` never used")
            for u in uses:
                ok = False
                for cm in re.finditer(r"\bcopy_checked\s*\(", rest):
                    p = cm.end() - 1
                    e = match_brace(rest, p)
                    if p < u < e and re.match(rf"\s*{var}\s*,?\s*$", rest[u:e]):
                        ok = True
                if not ok:
                    errs.append(f"C: copy closure `{var}` used outside the last argument of copy_checked")
    if seen != {"from_user", "to_user"}:
        errs.append(f"C: expected production calls of from_user and to_user, saw {sorted(seen)}")
    pt = strip(read(files, "crates/hal/src/pt_core.rs"))
    cc = [f for f in functions(pt) if f[0] == "copy_checked"]
    if len(cc) != 1:
        errs.append("C: pt_core::copy_checked not found exactly once")
    else:
        body = pt[cc[0][4]:cc[0][5]]
        v, c = body.find("validate_copy_span("), body.find("copy()")
        if v < 0 or c < 0 or not v < c or not re.search(r"Err\(e\)\s*=>\s*return\s+Err\(e\)", body[v:c]):
            errs.append("C: pt_core::copy_checked does not reject via validate_copy_span before copy()")
    for wrapper in ("copy_checked",):
        w = [f for f in fns if f[0] == wrapper]
        if len(w) != 1 or "pt_core::copy_checked(" not in code[w[0][4]:w[0][5]]:
            errs.append("C: uaccess::copy_checked must delegate to pt_core::copy_checked")

    # R: exported safe HAL fns forming pointers from integer params.
    allow = load_allow(allow_text if allow_text is not None else open(ALLOW, encoding="utf-8").read())
    pubm = pub_modules(files)
    found = set()
    for rel in rs_files("crates/hal"):
        mod = os.path.splitext(os.path.basename(rel))[0]
        if rel.count("/") != 3 or (mod not in pubm and mod != "lib"):
            continue
        code = strip(read(files, rel))
        tests = test_ranges(code)
        for name, vis, uns, params, b, e, s in functions(code):
            if vis != "pub" or uns or any(a < s < z for a, z in tests):
                continue
            ints = re.findall(r"(\w+)\s*:\s*(?:u64|usize|i64|u32)\b", params)
            names = [p for p in re.findall(r"(\w+)\s*:", params)]
            body = code[b:e]
            if rel != ua and any(USER_NAME.match(p) for p in names) and re.search(r"\bunsafe\b", body):
                found.add(f"user:{rel}::{name}")
            for um in re.finditer(r"\bunsafe\s*\{", body):
                ub = body[um.end() - 1:match_brace(body, um.end() - 1) + 1]
                hit = [p for p in ints if re.search(rf"\b{p}\b", ub)]
                if hit and PTR_FORM.search(ub):
                    found.add(f"{rel}::{name}")
    for key in sorted(found):
        if key not in allow:
            errs.append(f"R: {key}: exported safe fn forms a pointer from an integer parameter; "
                        f"confine it or justify its domain in {os.path.relpath(ALLOW, ROOT)}")
    for key in sorted(set(allow) - found):
        errs.append(f"R: stale allowlist entry {key}")
    return errs, found


MUTANTS = [
    ("crates/kernel/src/lib.rs", "no_std)]\n#![forbid(unsafe_code)]", "no_std)]\n#![deny(unsafe_code)]", "kernel forbid weakened"),
    ("crates/kernel/src/lib.rs", "no_std)]\n#![forbid(unsafe_code)]", "no_std)]\nuse core as _c;\n#![forbid(unsafe_code)]", "forbid moved out of crate attributes"),
    ("crates/kernel/src/lib.rs", "no_std)]\n#![forbid(unsafe_code)]", "no_std)]\n#![forbid(unsafe_code)]\nfn _m(p: u64) -> u8 { unsafe { *(p as *const u8) } }", "raw deref in kernel"),
    ("crates/kernel/Cargo.toml", "hal = { path = \"../hal\" }", "hal = { path = \"../hal\" }\nboot-bios = { path = \"../boot-bios\" }", "kernel gains an unsafe path dep"),
    ("crates/hal/src/uaccess.rs", "pub fn smap_active() -> bool {", "pub fn smap_active() -> bool {\n    unsafe { core::arch::asm!(\"stac\") }", "stac outside wrappers"),
    ("crates/hal/src/uaccess.rs", "unsafe { instruction_copy::from_user(dst.as_mut_ptr(), user_ptr, len) }\n            })\n        });",
     "unsafe { instruction_copy::from_user(dst.as_mut_ptr(), user_ptr, len) }\n            })\n        });\n        let _ = unsafe { instruction_copy::from_user(dst.as_mut_ptr(), user_ptr, len) };", "unchecked from_user"),
    ("crates/hal/src/uaccess.rs", "copy_checked(user_ptr, src.len(), active_page_accessible(true), copy)",
     "{ let _ = active_page_accessible(true); Err(copy()) }", "copy closure invoked without copy_checked"),
    ("crates/hal/src/uaccess.rs", "pub fn note_memcg_oom() {", "pub fn note_memcg_oom() {\n    let _ = unsafe { instruction_copy::stray_read(0x1000) };", "stray_read in production"),
    ("crates/hal/src/pt_core.rs", "        Err(e) => return Err(e),\n    }\n    let status = copy();", "        Err(_e) => {}\n    }\n    let status = copy();", "copy_checked ignores span denial"),
    ("crates/hal/src/phys.rs", "pub fn offset() -> u64 {", "pub fn peek(addr: u64) -> u8 {\n    unsafe { *(addr as *const u8) }\n}\npub fn offset() -> u64 {", "new exported raw deref"),
    ("crates/hal/src/phys.rs", "pub fn offset() -> u64 {", "pub fn poke(user_addr: u64) {\n    let _ = user_addr; unsafe { core::arch::asm!(\"nop\") }\n}\npub fn offset() -> u64 {", "user-named param reaches unsafe"),
]


def selftest():
    errs, _ = check()
    if errs:
        print("\n".join(errs))
        return 1
    bad = 0
    for rel, old, new, what in MUTANTS:
        files = {}
        src = read(files, rel)
        if src.count(old) != 1:
            print(f"selftest: mutant anchor not unique/present ({what}): {rel}")
            bad = 1
            continue
        files[rel] = src.replace(old, new)
        e, _ = check(files)
        print(f"mutant {'killed' if e else 'SURVIVED'}: {what}")
        bad |= not e
    # stale allowlist and missing allowlist entries
    _, found = check()
    if found:
        drop = "\n".join(l for l in open(ALLOW).read().splitlines() if not l.startswith(sorted(found)[0] + " "))
        e, _ = check(allow_text=drop)
        print(f"mutant {'killed' if e else 'SURVIVED'}: allowlist entry removed")
        bad |= not e
    e, _ = check(allow_text=open(ALLOW).read() + "\ncrates/hal/src/nope.rs::ghost stale\n")
    print(f"mutant {'killed' if e else 'SURVIVED'}: stale allowlist entry")
    bad |= not e
    return 1 if bad else 0


def main():
    if "--selftest" in sys.argv:
        sys.exit(selftest())
    errs, found = check()
    if "--list" in sys.argv:
        print("\n".join(sorted(found)))
    if errs:
        print("\n".join(errs))
        print(f"verify-uaccess-sites: FAILED ({len(errs)})")
        sys.exit(1)
    print(f"verify-uaccess-sites: ok (kernel forbid+no unsafe, stac only in 2 wrappers, "
          f"2 production copy sites gated by copy_checked, {len(found)} allowlisted exported raw-deref fns)")


if __name__ == "__main__":
    main()
