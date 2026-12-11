#!/usr/bin/env python3
"""Static K-b1 lint: every linux_abi handler fetches each user object once.

Scope: every `fn` in crates/kernel/src/linux_abi.rs and linux_abi/**.rs.
A *fetch* is a call to `copy_in`, `copy_from_user`, `read_user_cstr`,
`read_user_str_array` or `read_cstr_chunked`. Rules, per function body:

  R1 local  every `copy_in`/`copy_from_user` destination is a kernel local
            (`&mut x`, `&mut x[..]`, a `dst`/`buf` slice parameter), never a
            field or deref that another path could re-read as user state.
  R2 once   the same user-pointer expression is not fetched twice in one
            function unless the pointer is reassigned between the fetches.
  R3 loop   a fetch inside a loop must use a pointer that changes per
            iteration (mentions a variable assigned in the loop or the loop
            binding), so a loop cannot re-read one user address.

Exceptions are listed in ALLOW with the reason (each one is a deliberate,
documented re-read, e.g. futex compare-and-block). The runtime ledger
(`uaccess-ledger` feature) cross-checks the same property dynamically.

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = [ROOT / "crates/kernel/src/linux_abi.rs"] + sorted(
    (ROOT / "crates/kernel/src/linux_abi").rglob("*.rs"))
FETCH = re.compile(r"\b(copy_in|copy_from_user|read_user_cstr|read_user_str_array|read_cstr_chunked)\s*\(")
FN = re.compile(r"\bfn\s+(\w+)")
LOOP = re.compile(r"\b(for|while|loop)\b")

# (file-stem, fn, rule) -> reason
ALLOW = {
    ("linux_abi", "copy_in", "R2"):
        "fault-in retry after a FAILED copy: `copy_from_user` zeroes dst on Err "
        "(Kani prove_failed_copy_leaks_no_prefix), so the first attempt consumed nothing",
    ("linux_abi", "copy_in_current", "R2"):
        "same failed-copy retry as `copy_in` (fast path, then fault-in retry)",
    ("linux_abi", "fcntl_lock", "R2"):
        "the two `struct flock` reads are on disjoint paths: the first is in the "
        "non-file `else` branch, which always returns",
    ("linux_abi", "write_file_range_from_user", "R2"):
        "disjoint paths (feaf4904): the control-file `kbuf` fetch is inside an `if` "
        "that always returns `publish(..)`; only the other path fetches into `staged`",
}
# Pointer argument index per fetch kind (receiver excluded).
PTR_ARG = {"read_user_str_array": 1}


def strip(src):
    """Blank comments and string/char literals, keeping offsets."""
    out, i, n = list(src), 0, len(src)
    while i < n:
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            out[i:j] = " " * (j - i); i = j
        elif src.startswith("/*", i):
            j = src.find("*/", i + 2) + 2
            out[i:j] = [c if c == "\n" else " " for c in src[i:j]]; i = j
        elif src[i] == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == "\\" else 1
            out[i + 1:j] = [c if c == "\n" else " " for c in src[i + 1:j]]; i = j + 1
        elif src[i] == "'" and i + 2 < n and (src[i + 2] == "'" or src[i + 1] == "\\"):
            j = src.find("'", i + 2) + 1
            out[i:j] = " " * (j - i); i = j
        else:
            i += 1
    return "".join(out)


def match(s, i, o, c):
    d = 0
    for j in range(i, len(s)):
        if s[j] == o: d += 1
        elif s[j] == c:
            d -= 1
            if d == 0: return j
    return len(s)


def args(s, i):
    """Split call args starting at the '(' at i."""
    e = match(s, i, "(", ")")
    parts, d, cur = [], 0, i + 1
    for j in range(i + 1, e):
        ch = s[j]
        if ch in "([{": d += 1
        elif ch in ")]}": d -= 1
        elif ch == "," and d == 0:
            parts.append(s[cur:j].strip()); cur = j + 1
    parts.append(s[cur:e].strip())
    return [p for p in parts if p], e


def functions(s):
    for m in FN.finditer(s):
        b = s.find("{", m.end())
        semi = s.find(";", m.end())
        if b < 0 or (0 <= semi < b): continue
        yield m.group(1), b, match(s, b, "{", "}")


def loops(body):
    """(start, end, binding-vars) of loop bodies in body."""
    out = []
    for m in LOOP.finditer(body):
        b = body.find("{", m.end())
        if b < 0: continue
        head = body[m.end():b]
        bind = set(re.findall(r"\b([a-z_]\w*)\b", head.split(" in ")[0])) if m.group(1) == "for" else set()
        out.append((b, match(body, b, "{", "}"), bind))
    return out


def assigned(text):
    v = set(re.findall(r"\b([a-z_]\w*)\s*(?:[+\-*|&]?=)(?!=)", text))
    for pat in re.findall(r"\blet\s+([^=;]+?)\s*(?::[^=;]*)?=", text):
        v |= set(re.findall(r"\b([a-z_]\w*)\b", pat)) - {"mut", "ref"}
    return v


def norm(e):
    return re.sub(r"\s+", "", e)


LOCAL_DST = re.compile(r"^&mut\s+[a-z_]\w*(\s*\[[^\]]*\])?$|^[a-z_]\w*$")


def check(srcs):
    errs = []
    for path, src in srcs.items():
        s = strip(src)
        stem = Path(path).stem
        for name, b, e in functions(s):
            body = s[b:e]
            # skip nested fns: they are visited on their own
            calls = []
            for m in FETCH.finditer(body):
                a, _ = args(body, m.end() - 1)
                if not a: continue
                # method form `x.copy_in(ptr, dst)` vs closure arg forms
                kind = m.group(1)
                ptr = a[PTR_ARG.get(kind, 0)] if len(a) > PTR_ARG.get(kind, 0) else a[0]
                calls.append((m.start(), kind, ptr, a))
            lps = loops(body)
            line = lambda off: s.count("\n", 0, b + off) + 1
            for off, kind, ptr, a in calls:
                key = lambda r: (stem, name, r)
                if kind in ("copy_in", "copy_from_user") and len(a) >= 2 and key("R1") not in ALLOW:
                    if not LOCAL_DST.match(a[1]):
                        errs.append(f"{path.name}:{line(off)} {name}: R1 fetch dst `{a[1]}` is not a kernel local")
                for st, en, bind in lps:
                    if st < off < en and key("R3") not in ALLOW:
                        varying = assigned(body[st:en]) | bind
                        if not (set(re.findall(r"\b([a-z_]\w*)\b", ptr)) & varying):
                            errs.append(f"{path.name}:{line(off)} {name}: R3 loop re-fetches loop-invariant `{ptr}`")
                        break
            seen = {}
            for off, kind, ptr, a in calls:
                k = norm(ptr)
                if k in seen and (stem, name, "R2") not in ALLOW:
                    prev = seen[k]
                    between = body[prev:off]
                    vs = set(re.findall(r"\b([a-z_]\w*)\b", ptr))
                    if not (vs & assigned(between)):
                        errs.append(f"{path.name}:{line(off)} {name}: R2 `{ptr}` fetched twice")
                seen[k] = off
    return errs


MUTANTS = [
    # double fetch of the same header
    ("linux_abi.rs", "        self.copy_in(hdr, &mut h)?;\n",
     "        self.copy_in(hdr, &mut h)?;\n        self.copy_in(hdr, &mut h)?;\n"),
    # loop re-reading a fixed address
    ("linux_abi.rs", "            if let Err(e) = self.copy_in(iov_ptr + (i as u64) * 16, &mut iov) {",
     "            if let Err(e) = self.copy_in(iov_ptr, &mut iov) {"),
    # second argv fetch in execve
    ("linux_abi.rs", "    if argv_owned.is_empty() {\n",
     "    let _again = read_user_str_array(&parent, argv_ptr, 1024);\n    if argv_owned.is_empty() {\n"),
    # fetch into a non-local
    ("linux_abi.rs", "        self.copy_in(ptr, &mut b)?;\n", "        self.copy_in(ptr, &mut self.scratch)?;\n"),
]


def main():
    srcs = {p: p.read_text() for p in FILES if p.exists()}
    errs = check(srcs)
    for x in errs: print("FAIL", x)
    if errs: return 1
    n = sum(len(FETCH.findall(strip(t))) for t in srcs.values())
    print(f"copy-once: OK ({n} fetch sites in {len(srcs)} files)")
    if "--mutants" in sys.argv:
        bad = 0
        for f, old, new in MUTANTS:
            p = next(p for p in srcs if p.name == f)
            if srcs[p].count(old) != 1:
                print(f"MUTANT-STALE {f}: {old.strip()[:60]}"); bad = 1; continue
            m = dict(srcs); m[p] = srcs[p].replace(old, new)
            killed = bool(check(m))
            print(("killed " if killed else "SURVIVED ") + new.strip()[:70])
            bad |= not killed
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
