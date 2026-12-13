#!/usr/bin/env python3
"""Call-site refinement for the Verus CoW ledger (`cow_ledger_model.rs`).

`crates/hal/src/cow_ledger_model.rs` proves that each building step of fork
(root/table allocation, kernel slot copy, `share_tree` link, `populate_slot`
CoW alias / cache alias / private leaf copy / deep table copy), each
`cow_fault` step (in-place upgrade, copy + acked put or leak) and the
teardown walker keep the `cowref` ledger exact, over the named contracts of
the production decision functions. That covers `paging::fork_tree` only if
every page-table write there takes its value from those functions, behind
the guards the lemmas assume. This script checks it:

* every entry write in `mod fork_tree` (`m.set(`, `m.cas(`, `.cow_mark(`)
  and in `x86_64::cow_fault` matches exactly one row of STEPS (function,
  site text, guards that must appear earlier in the same function, the
  lemma it refines) or of OPEN / EXEMPT (named reason);
* every row still matches a site (no stale rows).

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGING = "crates/hal/src/paging.rs"
SITE = re.compile(r"\bm\.set\(|\.cas\(|\bm\.cow_mark\(|\bself\.set\(|slot\.compare_exchange\(|\binstall\(v")

# (function, exact site substring, guards before the site, lemma)
STEPS = [
    ("unshare_link", "if let Err(now) = m.cas(t, j, c, n) {",
     ["crate::pt_share::PushDown::Share(n) => {", "if !m.cow_share(c & ADDRESS) {", "if c != n {"], "lemma_shared_child_copy / lemma_share_retry"),
    ("unshare_link", "m.set(new, j, n);",
     ["crate::pt_share::PushDown::Share(n) => {", "if !m.cow_share(c & ADDRESS) {", "m.cow_put(c & ADDRESS);"], "lemma_shared_child_copy"),
    ("unshare_link", ".cas(table, i, e, crate::pt_share::adopt_link(e))",
     ["let t = e & ADDRESS;", "if !m.cow_is_shared(t) {"], "lemma_adopt_slot"),
    ("populate_slot", "match m.cow_mark(src, i, e) {",
     ["while cow_candidate(e) && m.cow_share(e & ADDRESS)"], "lemma_cow_alias"),
    ("populate_slot", "m.set(dst, i, marked);",
     ["while cow_candidate(e) && m.cow_share(e & ADDRESS)", "Ok(marked) =>"], "lemma_cow_alias"),
    ("populate_slot", "m.set(dst, i, e);",
     ["if level == 1 && is_alias_leaf(e) {", "if m.share(e & ADDRESS) {"], "lemma_alias_shared"),
    ("populate_slot", "m.set(dst, i, entry);",
     ["super::fork_plan::fork_copy_leaf(e, child)", "crate::pt_share::private_link(e, child)",
      "m.alloc_leaf()?", "m.alloc_zero()?"], "lemma_copy_leaf / lemma_copy_table"),
    ("clone_tree", "m.set(dst, i, k);",
     ["if let RootSlot::Kernel(k) = root_slot(i, m.entry(src, i))"], "lemma_kernel_slot"),
    ("share_tree", "m.set(dst, i, k);",
     ["if let super::fork_plan::RootSlot::Kernel(k) =", "super::fork_plan::root_slot(i, m.entry(src, i))"],
     "lemma_kernel_slot"),
    ("share_tree", "match m.cas(src, i, e, n) {",
     ["RootSlot::Link => {}", "if !m.cow_share(e & ADDRESS) {", "let n = crate::pt_share::shared_link(e);"],
     "lemma_share_slot"),
    ("share_tree", "m.set(dst, i, n);",
     ["let n = crate::pt_share::shared_link(e);", "Ok(()) => {"], "lemma_share_slot"),
    ("cow_fault", "match install(va, e, ne, None) {",
     ["match cow_break_step(e, shared) {", "CowStep::InPlace(ne) =>",
      "let shared = e & FLAG_COW != 0 && crate::cowref::is_shared(old);"], "lemma_break_in_place"),
    ("cow_fault", "match install(v, e, ne, Some(new.addr())) {",
     ["let ne = cow_break_entry(e, new.addr());", "match cow_break_commit(va, old,", "mm::alloc_frame_charged()"],
     "lemma_break_copy"),
    ("cow_fault", "slot.compare_exchange(e, ne, Ordering::AcqRel, Ordering::Acquire)",
     ["let guard = pt_share_hw::private_path(root, v).ok()?;"], "install: the CAS both cow_fault steps use"),
]
# Not modelled yet (cow_ledger_model "Still open"): listed so a new site fails.
OPEN = [
    ("walk", "if m.cas(t, i, e, 0).is_err() {", "lazy-share unmap (drop_covered) not yet modelled"),
    ("unshare_link", "m.set(new, j, c);", "unshare_link copy (push_down) not yet modelled"),
    ("unshare_link", "match m.cas(table, i, e, crate::pt_share::private_link(e, new)) {",
     "unshare_link install not yet modelled"),

]
EXEMPT = [
    ("cow_mark", "self.set(table, index, marked);", "ForkMemory primitive (the CAS of lemma_cow_alias)"),
    ("cas", "self.set(table, index, new);", "ForkMemory primitive (the CAS itself)"),
    ("descend", "m.set(table, index, leaf | flags.0);",
     "serialized child builder: fresh frames, not a CoW sharing step"),
    ("descend", "m.set(table, index, sub | FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE);",
     "serialized child builder: fresh table, not a CoW sharing step"),
]

FN = re.compile(r"^\s*(?:pub(?:\([a-z]+\))?\s+)?fn\s+(\w+)")


def regions(src):
    """(fn name, body lines) for fork_tree and for x86_64::cow_fault."""
    lines = src.splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("mod fork_tree {"))
    end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
    out = []
    cur, body = None, []
    for l in lines[start:end]:
        m = FN.match(l)
        if m:
            if cur:
                out.append((cur, body))
            cur, body = m.group(1), []
        body.append(l)
    if cur:
        out.append((cur, body))
    cf = next(i for i, l in enumerate(lines) if l.strip().startswith("pub fn cow_fault(va: u64) -> CowFault {")
              and l.startswith("    "))
    j = cf + 1
    while not lines[j].startswith("    }"):
        j += 1
    out.append(("cow_fault", lines[cf:j + 1]))
    return out


# Ordered, branch-local ownership transfers. Match tokens rather than lines so
# harmless formatting changes do not matter. This checks wiring, not CAS atomicity.
TRANSFERS = {
    "adopt only as sole holder": "if !m.cow_is_shared(t) { return m .cas(table, i, e, crate::pt_share::adopt_link(e))",
    "retry balances speculative child share": "if let Err(now) = m.cas(t, j, c, n) { m.cow_put(c & ADDRESS); c = now; continue; } } m.set(new, j, n);",
    "unpublished child destroyed on failed install": 'Err(_) => { destroy(m, new, child); Err("page-table link changed during unshare")',
    "replaced link drops exactly its old reference": "match m.cas(table, i, e, crate::pt_share::private_link(e, new)) { Ok(()) => { if !m.cow_put(t) { m.retire_subtree(t, child); } Ok(()) } Err(_) =>",
    "covered link drop after successful detach": "if s < lo || s.saturating_add(span) > hi { continue; } if !m.retire_room() { return Err(()); } if m.cas(t, i, e, 0).is_err() { continue; } if !m.cow_put(e & ADDRESS) { m.retire_subtree(e & ADDRESS, level - 1); }",
}


def compact(src):
    return re.sub(r"\s+", "", re.sub(r"//[^\n]*", "", src))


def check(src):
    errs = []
    rows = [(f, s, g, w) for f, s, g, w in STEPS] + [(f, s, [], w) for f, s, w in OPEN + EXEMPT]
    for reason, transfer in TRANSFERS.items():
        name = "walk" if reason.startswith("covered") else "unshare_link"
        bodies = [compact("\n".join(body)) for fn, body in regions(src) if fn == name]
        if sum(body.count(compact(transfer)) for body in bodies) != 1:
            errs.append(f"{name}: missing or ambiguous transfer: {reason}")
    used = [0] * len(rows)
    for fn, body in regions(src):
        text = "\n".join(body)
        for k, l in enumerate(body):
            if not SITE.search(l):
                continue
            hit = [n for n, r in enumerate(rows) if r[0] == fn and r[1] in l]
            if len(hit) != 1:
                errs.append(f"{fn}: unlisted or ambiguous page-table write: {l.strip()}")
                continue
            n = hit[0]
            used[n] += 1
            before = "\n".join(body[:k + 1])
            for g in rows[n][2]:
                if g not in before:
                    errs.append(f"{fn}: site '{rows[n][1]}' ({rows[n][3]}) lacks guard '{g}'")
        if fn == "cow_fault":
            guard = compact("""if crate::tlb::stale_possible() {
                let acknowledged = crate::tlb::flush_all_cpus();
                if !fork_plan::recovered_for_copy(acknowledged, crate::tlb::stale_possible()) {
                    return CowFault::Resolved;
                }
            }
            let new = match mm::alloc_frame_charged() {""")
            code = compact(text)
            call = "matchinstall(v,e,ne,Some(new.addr()))"
            if code.count(guard) != 1 or code.count(call) != 1 or code.index(guard) > code.index(call):
                errs.append("cow_fault: require acknowledged, still-clean recovery before copying")
            locked = compact("""let guard = pt_share_hw::private_path(root, v).ok()?;
                let slot = leaf_slot(&guard, root, v)?;
                if slot.load(Ordering::Acquire) != e { return Some(false); }
                let old = e & ADDR_MASK;
                if let Some(dst) = fresh {
                    if crate::tlb::stale_possible() { return None; }
                    unsafe { core::ptr::copy_nonoverlapping(
                        crate::phys::ptr::<u8>(old) as *const u8,
                        crate::phys::ptr::<u8>(dst), PAGE_SIZE as usize,
                    ) };
                } else if crate::cowref::is_shared(old) { return Some(false); }
                Some(slot.compare_exchange(e, ne, Ordering::AcqRel, Ordering::Acquire).is_ok(),)""")
            if code.count(locked) != 1 or code.count("core::ptr::copy_nonoverlapping(") != 1:
                errs.append("cow_fault: expected locked source revalidation through copy and CAS")
    for n, r in enumerate(rows):
        if used[n] == 0:
            errs.append(f"stale row: {r[0]}: {r[1]}")
    return errs


MUTANTS = [
    ("if slot.load(Ordering::Acquire) != e {", "if false {", "copy after source replacement"),
    ("if let Some(dst) = fresh {", "if let Some(dst) = fresh { drop(guard);", "unlock before source copy"),
    ("} else if crate::cowref::is_shared(old) {", "} else if false {", "in-place after racing share"),
    ("match install(v, e, ne, Some(new.addr()))", "match install(v, e, ne, Some(old))", "wrong copy destination"),
    ("recovered_for_copy(acknowledged, crate::tlb::stale_possible())", "recovered_for_copy(acknowledged, false)", "lost post-flush observation"),
    ("recovered_for_copy(acknowledged, crate::tlb::stale_possible())", "recovered_for_copy(true, crate::tlb::stale_possible())", "substituted recovery ACK"),
    ("if !m.cow_share(c & ADDRESS) {", "if false {", "push-down duplicates a child without taking its reference"),
    ("if !m.cow_is_shared(t) {", "if m.cow_is_shared(t) {", "adopt while still shared"),
    ("m.cow_put(c & ADDRESS);", "m.cow_put(new);", "rollback drops the wrong child"),
    ("if !m.cow_put(t) {", "if m.cow_put(t) {", "retire still-referenced old table"),
    ("m.retire_subtree(e & ADDRESS, level - 1);", "m.retire_subtree(t, level);", "retire parent instead of detached subtree"),
    ("while cow_candidate(e) && m.cow_share(e & ADDRESS)", "while m.cow_share(e & ADDRESS)",
     "fork CoW-aliases a non-candidate leaf"),
    ("let n = crate::pt_share::shared_link(e);", "let n = e;", "share_tree links in private form"),
    ("super::fork_plan::fork_copy_leaf(e, child)", "child | (e & !ADDRESS)", "leaf copy bypasses fork_copy_leaf"),
    ("                if m.share(e & ADDRESS) {\n                    m.set(dst, i, e);",
     "                {\n                    m.set(dst, i, e);", "cache alias without a reference"),
    ("let ne = cow_break_entry(e, new.addr());", "let ne = e | FLAG_WRITABLE;", "CoW copy installs an unverified entry"),
    ("            m.set(dst, i, entry);\n", "            m.set(dst, i, entry);\n            m.set(src, i, entry);\n",
     "new unlisted write site"),
]


def main():
    src = (ROOT / PAGING).read_text()
    errs = check(src)
    for e in errs:
        print(f"[fork-tree-steps] FAIL {e}", file=sys.stderr)
    if errs:
        return 1
    print(f"[fork-tree-steps] OK: {len(STEPS)} modelled sites, {len(OPEN)} open, {len(EXEMPT)} exempt")
    if "--mutants" in sys.argv:
        bad = 0
        for old, new, what in MUTANTS:
            if src.count(old) != 1:
                print(f"[fork-tree-steps] FAIL mutant pattern not unique: {what}", file=sys.stderr)
                bad = 1
            elif not check(src.replace(old, new)):
                print(f"[fork-tree-steps] FAIL mutant survived: {what}", file=sys.stderr)
                bad = 1
            else:
                print(f"[fork-tree-steps] killed mutant: {what}")
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
