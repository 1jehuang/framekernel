#!/usr/bin/env python3
"""Replayable-evidence gate: every proof root, Kani harness and lint script
named in docs/PROOF-COVERAGE.md must be wired into a replay gate.

Gate corpus = scripts/verify-all.sh, light-gates.sh, kani-safety-harnesses.sh
and verify-verus.sh plus every scripts/* file they reference, transitively.

  * scripts/X.{py,sh} cited in the doc: reachable from the corpus (or listed
    in NOT_GATES below with the reason it is a tool, not a proof).
  * crates/*/verus/X.rs cited: the file exists (verify-verus.sh verifies every
    crates/*/verus/*.rs) and verify-verus.sh is in the corpus.
  * a backticked name that is a #[kani::proof] in crates/: named somewhere in
    the corpus (kani-safety-harnesses.sh or a *-mutants.sh gate).

usage: check-proof-wiring.py [--list] [--selftest]
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = "docs/PROOF-COVERAGE.md"
ENTRY = [
    "scripts/verify-all.sh",
    "scripts/light-gates.sh",
    "scripts/kani-safety-harnesses.sh",
    "scripts/verify-verus.sh",
]
# cited Kani harnesses count as wired when named in the corpus or when
# verify-unsafe.sh (in the corpus) runs `kani -p <crate> --lib` unfiltered.
# Cited scripts that are tools/campaigns/receipts, not replayed proofs.
NOT_GATES = {
    "scripts/cloud-qemu.sh": "runner wrapper",
    "scripts/kani-harness.sh": "ad hoc single-harness runner",
    "scripts/run-qemu-syz-audit.sh": "sampled fuzz campaign (evidence, not a proof)",
}
SCRIPT_RE = re.compile(r"scripts/[A-Za-z0-9_.-]+\.(?:py|sh)")
ROOT_RE = re.compile(r"crates/[a-z0-9_-]+/verus/[a-z0-9_]+\.rs")
TICK_RE = re.compile(r"`([^`]+)`")
IDENT_RE = re.compile(r"(?:[a-z0-9_]+::)*([a-z_][a-z0-9_]*)")


def read(p):
    with open(os.path.join(ROOT, p), errors="replace") as f:
        return f.read()


def corpus(entry, files):
    """Transitive closure of scripts referenced from entry; returns {path: text}."""
    seen, todo = {}, list(entry)
    while todo:
        p = todo.pop()
        if p in seen or p not in files:
            continue
        seen[p] = files[p]
        # Only executable lines count: a script named in a comment is not run.
        code = "\n".join(l for l in files[p].splitlines() if not l.lstrip().startswith("#"))
        for q in SCRIPT_RE.findall(code):
            todo.append(q)
        # scripts calling siblings as "$ROOT/scripts/x" or "$(dirname $0)/x"
        for q in re.findall(r"(?:dirname[^)]*\)|\$\w+)/([A-Za-z0-9_.-]+\.(?:py|sh))", code):
            todo.append("scripts/" + q)
    return seen


def kani_harnesses():
    """{harness name: crate} for every #[kani::proof] under crates/."""
    names = {}
    for base in ("crates",):
        for d, _, fs in os.walk(os.path.join(ROOT, base)):
            for f in fs:
                if not f.endswith(".rs"):
                    continue
                s = open(os.path.join(d, f), errors="replace").read()
                if "kani::proof" not in s:
                    continue
                for m in re.finditer(r"#\[kani::proof\][^\n]*\n(?:\s*#\[[^\n]*\n)*\s*(?:pub(?:\([^)]*\))?\s+)?fn\s+(\w+)", s):
                    names[m.group(1)] = os.path.relpath(d, ROOT).split(os.sep)[1]
    return names


def check(doc, files, harnesses):
    gates = corpus(ENTRY, files)
    text = "\n".join(t for p, t in gates.items() if p != "scripts/check-proof-wiring.py")
    errs, items = [], []
    for s in sorted(set(SCRIPT_RE.findall(doc))):
        if s not in files:
            continue  # historical/removed script names in prose
        items.append(("script", s))
        if s not in gates and s not in NOT_GATES:
            errs.append(f"lint/script {s} cited in {DOC} but not reachable from {', '.join(ENTRY)}")
    for r in sorted(set(ROOT_RE.findall(doc))):
        items.append(("verus", r))
        if r not in files:
            errs.append(f"Verus root {r} cited in {DOC} does not exist (verify-verus.sh globs crates/*/verus/*.rs)")
        elif "scripts/verify-verus.sh" not in gates:
            errs.append(f"Verus root {r}: verify-verus.sh not in the gate corpus")
    cited = set()
    for t in (t for l in doc.splitlines() for t in TICK_RE.findall(l)):
        for m in IDENT_RE.finditer(t):
            if m.group(1) in harnesses:
                cited.add(m.group(1))
    for h in sorted(cited):
        items.append(("kani", h))
        if re.search(r"\b" + re.escape(h) + r"\b", text):
            continue
        # verify-unsafe.sh runs every harness of a whole crate's lib.
        crate = harnesses[h]
        whole = gates.get("scripts/verify-unsafe.sh", "")
        if re.search(r"^[^#\n]*kani[^\n]*-p " + crate + r" --lib(?![^\n]*--harness)", whole, re.M) or re.search(
            r'^[^#\n]*"\$\{KANI\[@\]\}" -p ' + crate + r" --lib(?![^\n]*--harness)", whole, re.M
        ):
            continue
        else:
            errs.append(f"Kani harness {h} cited in {DOC} is in no replay gate (add it to scripts/kani-safety-harnesses.sh)")
    return errs, items


def load():
    files = {}
    for f in os.listdir(os.path.join(ROOT, "scripts")):
        p = "scripts/" + f
        if os.path.isfile(os.path.join(ROOT, p)):
            files[p] = read(p)
    for d, _, fs in os.walk(os.path.join(ROOT, "crates")):
        if os.path.basename(d) == "verus":
            for f in fs:
                p = os.path.relpath(os.path.join(d, f), ROOT)
                files[p] = ""
    return files


def selftest(doc, files, harnesses):
    errs, items = check(doc, files, harnesses)
    if errs:
        print("selftest needs a green baseline:\n  " + "\n  ".join(errs))
        return 1
    bad = 0
    kinds = {}
    for k, v in items:
        kinds.setdefault(k, v)
    muts = []
    # Drop one: unwire a gated lint (strip its name from every gate script).
    lints = [v for k, v in items if k == "script" and v not in NOT_GATES and v not in ENTRY]
    s = next((v for v in lints if v.startswith("scripts/verify-") and v.endswith(".py")), None)
    if s:
        f2 = {p: (t.replace(s, "scripts/__dropped__") .replace(os.path.basename(s), "__dropped__") if p != s else t) for p, t in files.items()}
        muts.append((f"unwire {s}", f2, harnesses, doc))
    h = kinds.get("kani")
    if h:
        f2 = {p: (re.sub(r"\b" + h + r"\b", "__dropped__", t) if p.startswith("scripts/") else t) for p, t in files.items()}
        f2["scripts/verify-unsafe.sh"] = re.sub(r"(-p \w+ --lib)", r"\1 --harness only_this", f2["scripts/verify-unsafe.sh"])
        muts.append((f"drop harness {h} from replay", f2, harnesses, doc))
    r = kinds.get("verus")
    if r:
        f2 = dict(files)
        del f2[r]
        muts.append((f"delete Verus root {r}", f2, harnesses, doc))
    f2 = {p: t for p, t in files.items() if p != "scripts/verify-verus.sh"}
    f2["scripts/verify-all.sh"] = f2["scripts/verify-all.sh"].replace("verify-verus.sh", "x.sh")
    muts.append(("drop verify-verus from the gate corpus", f2, harnesses, doc))
    muts.append(("cite an unwired harness", files, {**harnesses, "prove___unwired": "modelcheck"}, doc + "\n`prove___unwired`\n"))
    for what, f2, hs, d in muts:
        e, _ = check(d, f2, hs)
        if e:
            print(f"killed mutant: {what}")
        else:
            print(f"FAIL mutant survived: {what}")
            bad = 1
    return bad


def main():
    doc = read(DOC)
    files = load()
    harnesses = kani_harnesses()
    if "--selftest" in sys.argv:
        rc = selftest(doc, files, harnesses)
        if rc:
            return rc
    errs, items = check(doc, files, harnesses)
    if "--list" in sys.argv:
        for k, v in items:
            print(f"{k:7} {v}")
    for e in errs:
        print("FAIL " + e)
    n = {}
    for k, _ in items:
        n[k] = n.get(k, 0) + 1
    print(f"check-proof-wiring: {len(items)} cited ({', '.join(f'{v} {k}' for k, v in sorted(n.items()))}), {len(errs)} unwired")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
