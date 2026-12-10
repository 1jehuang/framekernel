"""HAL cost-counter extraction for the Lean link (imported by sidedoor-lean-extract.py).

For each `impl Mapper for HalMapper` method in crates/kernel/src/sidedoor_hal.rs,
collect the `hal::...` functions it calls, then over-approximate the set of
`hal::cost` counters (`Cost::X`) each may bump: the transitive closure of
calls-by-name over every `fn` body in crates/hal/src (all same-named bodies
are unioned, method and free calls alike). Over-approximation is sound for
the claims made in Lean: "this model call can bump no TLB/frame counter".

Env: HAL_SRC (dir, default crates/hal/src), SIDEDOOR_HAL_SRC (file).
"""
import glob
import os
import re

KW = {
    "if", "while", "for", "match", "loop", "return", "Some", "Ok", "Err", "None",
    "assert", "debug_assert", "matches", "unsafe", "asm", "panic", "unreachable",
    "write", "writeln", "format_args", "cfg", "let", "as", "drop", "Self",
}
# std/core trait and container method names: never resolved by name (a HAL fn
# of the same name would be conflated with every Vec/Option/Mutex call).
# Documented imprecision: a HAL fn shadowing one of these is not followed.
GENERIC = {
    "new", "default", "read", "get", "set", "clone", "from", "into", "fmt", "len",
    "iter", "next", "lock", "insert", "remove", "push", "pop", "contains", "map",
    "eq", "cmp", "unwrap", "expect", "is_some", "is_none", "take", "replace", "load",
    "store", "swap", "as_ref", "as_mut", "deref", "deref_mut", "try_from", "with",
    "is_empty", "clear", "extend", "min", "max", "add", "sub", "start", "end",
}
MCALLS = {
    "map_4k": "map4k",
    "unmap_4k": "unmap4k",
    "protect_4k": "protect4k",
    "fresh_frame": "freshFrame",
    "flush": "flush",
    "copy_bytes": "copyBytes",
    "switch_root": "switchRoot",
}


class Fail(Exception):
    pass


def strip_tests(src):
    while True:
        m = re.search(r"#\[cfg\((?:test|kani)\)\]\s*(?:pub\s+)?mod\s+\w+\s*\{", src)
        if not m:
            return src
        dep = 0
        for j in range(m.end() - 1, len(src)):
            if src[j] == "{":
                dep += 1
            elif src[j] == "}":
                dep -= 1
                if dep == 0:
                    break
        src = src[: m.start()] + src[j + 1 :]


def bodies(src):
    src = strip_tests(re.sub(r"//[^\n]*", "", src))
    for m in re.finditer(r"\bfn\s+(\w+)[^{;]*\{", src):
        i = m.end() - 1
        dep = 0
        for j in range(i, len(src)):
            if src[j] == "{":
                dep += 1
            elif src[j] == "}":
                dep -= 1
                if dep == 0:
                    break
        yield m.group(1), src[i:j]


def hal_graph(hal_dir):
    fns = {}
    # Only modules rustc compiles into the HAL (declared in lib.rs): Verus-only
    # model files under src/ (e.g. frame_compose.rs, declared by no `mod`) define ghost `alloc`/`free`
    # whose names would otherwise pollute the production call graph.
    mods = set()
    for q in glob.glob(os.path.join(hal_dir, "**", "*.rs"), recursive=True):
        t = open(q).read()
        mods |= set(re.findall(r"\bmod\s+(\w+)\s*;", t))
        mods |= set(re.findall(r'#\[path\s*=\s*"(?:[^"]*/)?(\w+)\.rs"\]', t))
    mods = mods or None
    for p in sorted(glob.glob(os.path.join(hal_dir, "*.rs"))):
        stem = os.path.basename(p)[:-3]
        if mods is not None and stem != "lib" and stem not in mods:
            continue
        for name, body in bodies(open(p).read()):
            fns.setdefault(name, []).append(body)
    if not fns:
        raise Fail(f"no HAL fns under {hal_dir}")
    return fns


def costs_of(fns, root):
    seen, todo, costs = set(), [root], set()
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        for b in fns.get(n, []):
            costs |= set(re.findall(r"\bCost::([A-Z]\w*)", b))
            # every identifier naming a HAL fn: calls and fn-pointer arguments
            # (`scrub_before_exposure(issued, 1, zero_frame)`), not macros.
            names = re.findall(r"\b([a-z_][a-z0-9_]*)\s*(?:::<[^>]*>)?\(", b)
            names += re.findall(r"[(,]\s*(?:[\w:]*::)?([a-z_][a-z0-9_]*)\s*(?=[,)])", b)
            todo += [c for c in names if c not in KW and c not in GENERIC and c in fns]
    return costs


def mapper_calls(sd_hal_src):
    src = re.sub(r"//[^\n]*", "", sd_hal_src)
    m = re.search(r"impl Mapper for HalMapper \{", src)
    if not m:
        raise Fail("impl Mapper for HalMapper not found")
    i = m.end() - 1
    dep = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            dep += 1
        elif src[j] == "}":
            dep -= 1
            if dep == 0:
                break
    out = {}
    for name, body in bodies(src[i + 1 : j]):
        if name not in MCALLS:
            raise Fail(f"unknown Mapper method {name}")
        out[MCALLS[name]] = sorted(set(re.findall(r"\bhal::(?:\w+::)*(\w+)\s*\(", body)))
    if set(out) != set(MCALLS.values()):
        raise Fail(f"Mapper methods missing: {set(MCALLS.values()) - set(out)}")
    return out


def all_cost_kinds(hal_dir):
    s = open(os.path.join(hal_dir, "cost.rs")).read()
    m = re.search(r"pub enum Cost \{(.*?)\n\}", s, re.S)
    if not m:
        raise Fail("enum Cost not found")
    body = re.sub(r"//[^\n]*", "", m.group(1))
    return [re.match(r"\s*(\w+)", v).group(1) for v in body.split(",") if v.strip()]


SYSCALLS = {"mmap": "sys_mmap", "munmap": "sys_munmap", "mprotect": "sys_mprotect"}


def generate(sd_hal_src, hal_dir, kernel_dir=None):
    fns = hal_graph(hal_dir)
    kinds = all_cost_kinds(hal_dir)
    calls = mapper_calls(sd_hal_src)
    lines = [
        "/-- `hal::cost::Cost` (extracted). -/",
        "inductive HalCost | " + " | ".join(kinds),
        "  deriving DecidableEq, Repr",
        "",
        "/-- HAL functions each `HalMapper` method calls (extracted from sidedoor_hal.rs). -/",
        "def halCalls : MCall → List String",
    ]
    for mc in MCALLS.values():
        pat = ".copyBytes _" if mc == "copyBytes" else "." + mc
        lines.append(f"  | {pat} => [{', '.join(repr(c).replace(chr(39), chr(34)) for c in calls[mc])}]")
    lines += [
        "",
        "/-- Over-approximation of the `hal::cost` counters each `HalMapper` call may bump",
        "(transitive call closure over crates/hal/src). -/",
        "def halMayCharge : MCall → List HalCost",
    ]
    for mc in MCALLS.values():
        ks = set()
        for c in calls[mc]:
            ks |= costs_of(fns, c)
        bad = ks - set(kinds)
        if bad:
            raise Fail(f"unknown cost kinds {bad}")
        pat = ".copyBytes _" if mc == "copyBytes" else "." + mc
        lines.append(f"  | {pat} => [{', '.join('.' + k for k in kinds if k in ks)}]")
    if kernel_dir:
        g = {n: list(b) for n, b in fns.items()}
        for n, b in hal_graph(kernel_dir).items():
            g.setdefault(n, []).extend(b)
        lines += ["", "/-- Real Linux mm syscall handlers (crates/kernel/src/linux_abi.rs). -/",
                  "inductive Sys | " + " | ".join(SYSCALLS), "  deriving DecidableEq, Repr", "",
                  "/-- Over-approximation of the counters each real handler may bump (call",
                  "closure over crates/kernel/src + crates/hal/src, merged by fn name). -/",
                  "def sysMayCharge : Sys → List HalCost"]
        for k, fn in SYSCALLS.items():
            if fn not in g:
                raise Fail(f"{fn} not found in {kernel_dir}")
            ks = costs_of(g, fn)
            lines.append(f"  | .{k} => [{', '.join('.' + c for c in kinds if c in ks)}]")
        # The may-set loses multiplicity and cannot distinguish a newly added
        # direct allocation from an already reachable transitive charge.
        abi = open(os.path.join(kernel_dir, "linux_abi.rs")).read()
        handlers = [body for name, body in bodies(abi) if name == "sys_munmap"]
        if len(handlers) != 1:
            raise Fail("expected one sys_munmap implementation in linux_abi.rs")
        sites = len(re.findall(r"\balloc_table\s*\(", handlers[0]))
        lines += ["", "/-- Direct textual `alloc_table` calls in the Rust munmap handler. -/",
                  f"def munmapDirectTableSites : Nat := {sites}"]
    return "\n".join(lines) + "\n"
