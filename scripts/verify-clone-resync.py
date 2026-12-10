#!/usr/bin/env python3
"""Every clone path re-seeds the CSPRNG and resyncs CLOCK_MONOTONIC before
its first Ring 3 return.

The arithmetic is proved in Verus (rng_core: reseed_mix/step; clock_resync:
thaw_mono_lag/import_mono_lag/guest_mono). This pins that production code
reaches it on every path that makes a process from another one's state:

1. `mono_lag` is written only by: the parent copy in fork
   (spawn_child_context_with) and execve (exec_replace), the copy in
   live_snapshot::capture (then overwritten per clone, below), the
   Verus-proved `thaw_mono_lag` in thaw, and the Verus-proved
   `import_mono_lag` in image import. Nothing else may write it.
2. thaw: every clone made by `capture` gets `thaw_mono_lag` in the same
   loop, before it is pushed to the tree.
3. CSPRNG: spawn_child_context_with (used by fork/clone and by capture for
   every thaw) and execve call `reseed_on_fork()`; `capture` goes through
   spawn_child_context_with. (SandboxRng copies only via reseeding
   fork/thaw: verify-ring3-gate.py rule 4.)

`--selftest` re-runs the check on mutated sources and requires each mutant
to be caught.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "crates/kernel/src"

ALLOWED = {
    "linux_abi/tasks.rs": ["child.mono_lag = parent.mono_lag;", "new.mono_lag = old.mono_lag;"],
    "linux_abi/tasks/live_snapshot.rs": [
        "c.mono_lag = p.mono_lag;",
        "child.mono_lag = crate::clock::thaw_mono_lag(src.mono_lag, snap.frozen_mono_ns, thaw_now);",
    ],
    "linux_abi/tasks/live_snapshot/image_io.rs": [
        "p.mono_lag = crate::clock::import_mono_lag(mono_ns, w(2));",
    ],
}


def fn_body(src, name):
    m = re.search(r"\bfn\s+" + re.escape(name) + r"\b[^{]*\{", src)
    if not m:
        return ""
    i, d = m.end(), 1
    while d and i < len(src):
        d += {"{": 1, "}": -1}.get(src[i], 0)
        i += 1
    return src[m.start():i]


def strip_tests(t):
    k = t.find("#[cfg(test)] mod tests")
    return t if k < 0 else t[:k]


def norm(t):
    """Whitespace-insensitive (rustfmt may rewrap a pinned statement)."""
    return re.sub(r"\s+", " ", t)


def check(files):
    errs = []
    files = {r: norm(re.sub(r"//[^\n]*", "", t)) for r, t in files.items()}
    for rel, t in files.items():
        for st in strip_tests(t).split(";"):
            s = st.strip().rsplit("{", 1)[-1].rsplit("}", 1)[-1].strip() + ";"
            if not re.search(r"\.mono_lag\s*(=|\+=|-=)[^=]", s):
                continue
            if s not in ALLOWED.get(rel, []):
                errs.append(f"{rel}: unvetted mono_lag write: {s}")
    for rel, lines in ALLOWED.items():
        for s in lines:
            if s not in files.get(rel, ""):
                errs.append(f"{rel}: missing pinned write: {s}")
    tasks = files.get("linux_abi/tasks.rs", "")
    sc = fn_body(tasks, "spawn_child_context_with")
    if "child.rng.reseed_on_fork();" not in sc:
        errs.append("spawn_child_context_with does not reseed the CSPRNG")
    la = files.get("linux_abi.rs", "")
    if "child.rng.reseed_on_fork(); tasks::exec_replace(" not in la:
        errs.append("execve does not reseed the CSPRNG before exec_replace")
    ls = files.get("linux_abi/tasks/live_snapshot.rs", "")
    if "spawn_child_context_with(p, pid, true, inet_ns)" not in fn_body(ls, "capture"):
        errs.append("capture bypasses spawn_child_context_with (no reseed)")
    if "let mut child = capture(src, pid, ns);" not in fn_body(ls, "capture_for_thaw"):
        errs.append("capture_for_thaw bypasses capture (no reseed)")
    th = fn_body(ls, "thaw")
    c = th.find("let mut child = capture_for_thaw(src, pid, inet_ns.clone(), cur);")
    m = th.find("child.mono_lag = crate::clock::thaw_mono_lag(")
    p = th.find("tree.push((child, regs));")
    if not (0 <= c < m < p):
        errs.append("thaw: a captured clone is not resynced (thaw_mono_lag) before joining the tree")
    return errs


def load():
    out = {}
    for p in SRC.rglob("*.rs"):
        out[str(p.relative_to(SRC))] = p.read_text()
    return out


MUTANTS = [
    ("linux_abi/tasks/live_snapshot.rs",
     "                child.mono_lag =\n                    crate::clock::thaw_mono_lag(src.mono_lag, snap.frozen_mono_ns, thaw_now);\n", ""),
    ("linux_abi/tasks/live_snapshot.rs",
     "let mut child = capture(src, pid, ns);", "let mut child = spawn_child_context_with(src, pid, true, ns).unwrap();"),
    ("linux_abi/tasks/live_snapshot/image_io.rs",
     "crate::clock::import_mono_lag(mono_ns, w(2))", "mono_ns.wrapping_sub(w(2))"),
    ("linux_abi/tasks.rs", "    child.rng.reseed_on_fork();\n    child.task.pgid", "    child.task.pgid"),
    ("linux_abi.rs", "    child.rng.reseed_on_fork();\n    tasks::exec_replace(", "    tasks::exec_replace("),
    ("linux_abi/tasks.rs", "    child.mono_lag = parent.mono_lag;\n", "    child.mono_lag = 0;\n"),
]


def main():
    files = load()
    errs = check(files)
    if errs:
        print("verify-clone-resync: FAIL")
        for e in errs:
            print("  " + e)
        sys.exit(1)
    if "--selftest" in sys.argv:
        for i, (rel, old, new) in enumerate(MUTANTS):
            assert files[rel].count(old) == 1, (rel, old)
            m = dict(files)
            m[rel] = files[rel].replace(old, new)
            if not check(m):
                print(f"verify-clone-resync: mutant {i} SURVIVED")
                sys.exit(1)
        print(f"verify-clone-resync: {len(MUTANTS)} mutants killed")
    print("verify-clone-resync: ok (every clone path reseeds and resyncs via the proved functions)")


main()
