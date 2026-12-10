#!/usr/bin/env python3
"""Call-site completeness for the Verus frame/TLB refinement (FA-1/2/4).

`crates/hal/src/frame_tlb_model.rs` proves (`refine_may_release`,
`refine_reclaim_leaf`) that the production gates in `tlb_retire.rs` only
return "release" when the model's `Free` step is enabled. That theorem only
covers production if every page-table path that releases a frame a leaf
pointed at decides through one of those gates. This script checks it:

* every release sink in `crates/hal/src/paging.rs` (a leaf frame freed,
  a leaf reference dropped, a whole tree destroyed, a shared leaf handed to
  CoW break) sits in a function listed in GATED or EXEMPT;
* in a GATED function a gate call (`tlb_retire::may_release(`,
  `reclaim_leaf(`) appears before the sink, and no raw ack test
  (`|| flush_tlb(`, `if ok {`) decides a release on its own;
* EXEMPT entries name why no TLB can cache the frame;
* every table entry still matches a sink (no stale rows).

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGING = "crates/hal/src/paging.rs"

SINKS = [
    r"dealloc_frame\(PhysFrame::from_cleared_leaf\(",
    r"(?<!fn )\brelease_leaf\(",
    r"Reclaim::Owned\(a\)\s*=>",
    r"Reclaim::Shared\(a\)\s*=>",
    r"\bdestroy\(&mut Hardware",
    r"\bbreak_share\(va,",
]

GATES = ("tlb_retire::may_release(", "reclaim_leaf(")
# A release decided by a raw ack instead of a gate.
RAW = re.compile(r"\|\|\s*flush_tlb\(|\bif ok \{|\bif acked \{")

GATED = {
    "map_4k",  # releases only what map_4k_borrowed's gate returned
    "map_4k_shared",
    "map_4k_shm",
    "unmap_4k_entry",
    "retire_stale",
    "destroy_user_pml4",
    "try_unmap_owned_range",
    "try_protect_range",
    "cow_break_commit",
    "drain_retired",
}

EXEMPT = {
    "release_leaf": "definition; every caller is GATED and checked here",
    "free": "TableWalker::free of `destroy`, reached only through GATED destroy_user_pml4/drain_retired",
    "register_user_root": "KPTI shadow of a fresh root never loaded in CR3, so never cached",
}


def fn_spans(src):
    """(name, start, end) of every `fn` by brace matching."""
    out = []
    for m in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^{;]*?>)?\s*\(", src):
        i = src.find("{", m.end())
        semi = src.find(";", m.end())
        if i < 0 or (0 <= semi < i and "where" not in src[m.end():semi]):
            continue
        depth, j = 0, i
        while j < len(src):
            c = src[j]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), m.start(), j))
    return out


def innermost(spans, pos):
    best = None
    for name, s, e in spans:
        if s <= pos <= e and (best is None or s > best[1]):
            best = (name, s, e)
    return best


def test_region(src, pos):
    """Inside a `#[cfg(test)]` / `#[cfg(kani)]` module or test fn."""
    head = src[:pos]
    for m in re.finditer(r"#\[cfg\((?:test|kani|any\(test, kani\))\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{", head):
        depth, j = 0, m.end() - 1
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if m.start() < pos < j:
            return True
    return False


def check(src):
    errs = []
    spans = fn_spans(src)
    seen = set()
    for pat in SINKS:
        for m in re.finditer(pat, src):
            pos = m.start()
            if test_region(src, pos):
                continue
            line = src.count("\n", 0, pos) + 1
            f = innermost(spans, pos)
            if f is None:
                errs.append(f"{PAGING}:{line}: release sink outside any fn")
                continue
            name, s, _ = f
            seen.add(name)
            if name in EXEMPT:
                continue
            if name not in GATED:
                errs.append(f"{PAGING}:{line}: release in `{name}` not routed through a tlb_retire gate (add to GATED or EXEMPT with a reason)")
                continue
            body = src[s:pos]
            if name != "map_4k" and not any(g in body for g in GATES):
                errs.append(f"{PAGING}:{line}: `{name}` releases before any tlb_retire gate")
            if RAW.search(body.split("{", 1)[-1]) and not any(g in body for g in GATES):
                errs.append(f"{PAGING}:{line}: `{name}` decides release from a raw ack")
            for r in RAW.finditer(body):
                # A raw ack is fine only as an argument of a gate on the same line.
                ln = body[body.rfind("\n", 0, r.start()) + 1: body.find("\n", r.start())]
                if not any(g in ln for g in GATES) and "flush_active_user_cpus" not in ln and "fold(" not in ln:
                    errs.append(f"{PAGING}:{line}: `{name}` raw ack `{r.group(0)}` decides a release outside a gate")
    # map_4k releases the leaf map_4k_borrowed returns: 0 (leaked) unless
    # its may_release gate passed.
    mb = [x for x in spans if x[0] == "map_4k_borrowed"]
    if not any("tlb_retire::may_release(" in src[a:b] and "return Ok(0)" in src[a:b] for _, a, b in mb):
        errs.append("map_4k_borrowed no longer returns 0 unless its may_release gate passed")
    for n in sorted((GATED | set(EXEMPT)) - seen):
        errs.append(f"stale table entry `{n}`: no release sink found")
    return errs


MUTANTS = [
    ("map_4k_shm bypasses may_release with the raw ack",
     "        let present = old & FLAG_PRESENT != 0;\n        if crate::tlb_retire::may_release(present, !present || flush_tlb(vaddr)) {\n            release_leaf(old);\n        }\n        Ok(())\n    }\n\n    /// Unmap and return",
     "        if old & FLAG_PRESENT == 0 || flush_tlb(vaddr) {\n            release_leaf(old);\n        }\n        Ok(())\n    }\n\n    /// Unmap and return"),
    ("CoW commit frees the old frame without the gate",
     "        if crate::tlb_retire::may_release(true, flush_tlb(va)) {\n            mm::dealloc_frame(PhysFrame::from_cleared_leaf(old));",
     "        if flush_tlb(va) {\n            mm::dealloc_frame(PhysFrame::from_cleared_leaf(old));"),
    ("protect hands shared leaves to CoW break on a raw ack",
     "            if crate::tlb_retire::may_release(true, ok) {\n                for &(va, e, broken)",
     "            if ok {\n                for &(va, e, broken)"),
    ("new ungated free path",
     "    pub fn active_pml4() -> u64 {",
     "    pub fn sneaky(e: u64) {\n        mm::dealloc_frame(PhysFrame::from_cleared_leaf(e));\n    }\n\n    pub fn active_pml4() -> u64 {"),
    ("map_4k_borrowed returns the replaced leaf without its gate",
     "        if !crate::tlb_retire::may_release(present, !present || flush_tlb(vaddr)) {\n            // Stale",
     "        if !(!present || flush_tlb(vaddr)) {\n            // Stale"),
    ("destroy_user_pml4 drops its gate",
     "        if !crate::tlb_retire::may_release(true, crate::tlb::flush_all_cpus_scoped(user_root)) {",
     "        if !crate::tlb::flush_all_cpus_scoped(user_root) {"),
]


def main():
    src = (ROOT / PAGING).read_text()
    errs = check(src)
    for e in errs:
        print(f"[frame-release] FAIL {e}", file=sys.stderr)
    if errs:
        return 1
    print("[frame-release] every paging.rs frame release decides through a Verus-verified tlb_retire gate")
    if "--mutants" in sys.argv:
        bad = 0
        for what, old, new in MUTANTS:
            if src.count(old) != 1:
                print(f"[frame-release] FAIL mutant '{what}': pattern not found exactly once", file=sys.stderr)
                bad = 1
            elif not check(src.replace(old, new)):
                print(f"[frame-release] FAIL mutant survived: {what}", file=sys.stderr)
                bad = 1
            else:
                print(f"[frame-release] killed mutant: {what}")
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
