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

GATES = ("tlb_retire::release_batch(", "tlb_retire::may_release(", "reclaim_leaf(", "tlb_retire::retire_replaced(", "tlb_retire::retire_cleared(", "tlb_retire::retire_tree(")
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


STALE_CALL = "crate::tlb_retire::reclaim_stale(leaf.entry, leaf.seq, leaf.root, ack.seq, ack.root, ack.ok)"
# Pin the complete adapter so an ignored gate cannot authorize a later sink.
RECLAIM_ARMS = """ {
    super::Reclaim::Leak => None,
    super::Reclaim::Shared(a) => {
        let f = mm::SharedFrame::from_shared_leaf(a);
        mm::shared_dec(f);
        super::hands_out_shared(leaf.entry).then_some(Unmapped::Shared)
    }
    super::Reclaim::Owned(a) => Some(Unmapped::Owned(PhysFrame::from_cleared_leaf(a))),
}"""
STALE_BODY = "match " + STALE_CALL + RECLAIM_ARMS
# Pin the clear result through the match, including the binding of e, so a
# shadowed entry or an unconditional early return cannot bypass the guard.
UNMAP_BODY = """if fork_mapping_locked(read_cr3()) {
    return None;
}
let (e, rc) = crate::tlb_retire::retire_cleared(&mut LeafAt {
    vaddr,
    clear: Some(|| {
        let e = {
            let _g = pt_share_hw::private_path(read_cr3(), vaddr)?;
            walk::unmap_4k_entry_in(&mut ActiveTables, read_cr3(), vaddr)
                .ok_or("no leaf")?
        };
        pt_share_hw::drain_retired();
        Ok(e)
    }),
})
.ok()?;
match rc""" + RECLAIM_ARMS.replace("hands_out_shared(leaf.entry)", "hands_out_shared(e)")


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
            name, s, end = f
            seen.add(name)
            if name in EXEMPT:
                continue
            if name not in GATED:
                errs.append(f"{PAGING}:{line}: release in `{name}` not routed through a tlb_retire gate (add to GATED or EXEMPT with a reason)")
                continue
            if name == "unmap_4k_entry":
                adapter = re.sub(r"//[^\n]*", "", src[src.index("{", s)+1:end])
                if adapter.split() != UNMAP_BODY.split():
                    errs.append(f"{PAGING}:{line}: unmap_4k_entry must guard the cache marker with hands_out_shared(e) on the original cleared entry")
            if name == "retire_stale":
                if src[src.index("{", s)+1:end].split() != STALE_BODY.split():
                    errs.append(f"{PAGING}:{line}: retire_stale must match reclaim_stale with the original leaf and ack")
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
    if not any("tlb_retire::retire_replaced(" in src[a:b] and re.search(r"if !release \{\s*(//[^\n]*\s*)*return Ok\(0\);", src[a:b]) for _, a, b in mb):
        errs.append("map_4k_borrowed no longer returns 0 unless its may_release gate passed")
    for n in sorted((GATED | set(EXEMPT)) - seen):
        errs.append(f"stale table entry `{n}`: no release sink found")
    errs += check_premises(src, spans)
    return errs


# Gate premises (FA-3): the PTE is cleared before the gate is consulted and
# the ack is of a shootdown of that leaf issued after the clear.
# Single-leaf paths run through the Verus-verified `tlb_retire::retire_*`
# (clear, then shootdown; `acked_after_clear`), via the `LeafAt` adapter.
COMPOSED = {
    "map_4k_borrowed": ("retire_replaced", "walk::map_4k_in("),
    "map_4k_shared": ("retire_replaced", "walk::map_4k_soft_in("),
    "map_4k_shm": ("retire_replaced", "walk::map_4k_soft_in("),
    "unmap_4k_entry": ("retire_cleared", "walk::unmap_4k_entry_in("),
    # CoW break: the clear is the caller's compare-exchange install of the
    # broken leaf at `vaddr` (Verus `retire_replaced`).
    "cow_break_commit": ("retire_replaced", "install("),
}
# Batched paths: every leaf clear of a chunk precedes its one shootdown.
BATCHED = {
    "try_unmap_owned_range": "walk::unmap_4k_entry_in(",
    "try_protect_range": "walk::protect_page_in(",
}
FLUSH = re.compile(r"\bflush_tlb\(|flush_active_user_cpus\(|tlb::flush_")
CLEARS = re.compile(r"walk::(map_4k_in|map_4k_soft_in|unmap_4k_entry_in|protect_page_in)\(")


def brace_end(src, i):
    depth = 0
    while i < len(src):
        if src[i] == "{":
            depth += 1
        elif src[i] == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return i


def check_premises(src, spans):
    errs = []
    by = {}
    for n, a, b in spans:
        if not test_region(src, a):
            by.setdefault(n, (a, b))
    # The adapter: clear runs the closure once; shootdown flushes its own vaddr.
    m = re.search(r"impl<C: FnOnce\(\) -> Result<u64, &'static str>> crate::tlb_retire::LeafRetire for LeafAt<C> \{", src)
    if not m:
        errs.append("LeafAt adapter for tlb_retire::LeafRetire missing")
    else:
        body = src[m.end():brace_end(src, m.end() - 1)]
        sd = re.search(r"fn shootdown\(&mut self\) -> bool \{\s*flush_tlb\(self\.vaddr\)\s*\}", body)
        cl = re.search(r"fn clear\(&mut self\) -> Result<u64, &'static str> \{\s*match self\.clear\.take\(\) \{\s*Some\(c\) => c\(\),\s*None => Err\(", body)
        if not sd:
            errs.append("LeafAt::shootdown is not exactly flush_tlb(self.vaddr) (ack of another address or no shootdown)")
        if not cl:
            errs.append("LeafAt::clear does not run its clear closure exactly once")
    for fn, (gate, prim) in COMPOSED.items():
        if fn not in by:
            errs.append(f"composed path `{fn}` missing")
            continue
        a, b = by[fn]
        body = src[a:b]
        g = body.find(f"tlb_retire::{gate}(&mut LeafAt {{")
        if g < 0:
            errs.append(f"`{fn}` does not retire its leaf through tlb_retire::{gate}(&mut LeafAt {{..}})")
            continue
        lit = body[g:brace_end(body, body.find("{", g))]
        if not re.search(r"LeafAt \{\s*vaddr,\s*clear: Some\(\|\|", lit):
            errs.append(f"`{fn}` LeafAt does not shoot down the cleared vaddr")
        if not re.search(re.escape(prim) + r"[^;]*\bvaddr\b", lit):
            errs.append(f"`{fn}` clear closure does not run {prim}..vaddr..)")
        outside = body[:g] + body[g + len(lit):]
        if FLUSH.search(outside):
            errs.append(f"`{fn}` shoots down outside the verified clear-then-shootdown order")
        if CLEARS.search(outside):
            errs.append(f"`{fn}` writes a leaf outside the verified clear closure")
        if FLUSH.search(lit):
            errs.append(f"`{fn}` clear closure shoots down (ack may predate the clear)")
    # Whole tree (destroy_user_pml4): unloaded check, then a full flush of
    # every CPU, through Verus `retire_tree` and the `RootAt` adapter.
    m = re.search(r"impl crate::tlb_retire::LeafRetire for RootAt \{", src)
    if not m:
        errs.append("RootAt adapter for tlb_retire::LeafRetire missing")
    else:
        body = src[m.end():brace_end(src, m.end() - 1)]
        if not re.search(r"fn shootdown\(&mut self\) -> bool \{\s*crate::tlb::flush_all_cpus\(\)\s*\}", body):
            errs.append("RootAt::shootdown is not exactly the all-CPU flush")
        cl = re.search(r"fn clear\(&mut self\)[^{]*\{(.*?)Ok\(self\.root\)", body, re.S)
        if not cl or "self.root == read_cr3()" not in cl.group(1) or "SERIAL_CHILD.load(Ordering::Acquire) == self.root" not in cl.group(1) or "return Err(" not in cl.group(1):
            errs.append("RootAt::clear does not refuse the active / serialized-fork root")
        if not cl or not re.search(r"if !crate::tlb::root_unloaded_everywhere\(self\.root\) \{[^}]*return Err\(", cl.group(1)):
            errs.append("RootAt::clear does not refuse a root another CPU has loaded (tlb_retire::root_unloaded)")
    # Every CR3 load records its root for that check: the one Rust writer of
    # a new root (`write_cr3`) and the IPI kernel-root adoption.
    wc = re.search(r"pub\(super\) unsafe fn write_cr3\(pml4_phys: u64\) \{(.*?)\n    \}\n", src, re.S)
    if not wc or wc.group(1).find("crate::tlb::note_loaded(pml4_phys & ADDR_MASK);") < 0 or \
            wc.group(1).find("crate::tlb::note_loaded(pml4_phys & ADDR_MASK);") > wc.group(1).find('asm!("mov cr3'):
        errs.append("write_cr3 does not record its root (tlb::note_loaded) before the CR3 write")
    if "destroy_user_pml4" in by:
        a, b = by["destroy_user_pml4"]
        body = src[a:b]
        g, d = body.find("tlb_retire::retire_tree(&mut RootAt {"), body.find("super::destroy(&mut Hardware, root, 4)")
        if not 0 <= g < d:
            errs.append("destroy_user_pml4 frees the tree without retire_tree(&mut RootAt {..}) first")
        if FLUSH.search(body):
            errs.append("destroy_user_pml4 shoots down outside retire_tree")
    # Match complete adapters, including the statement boundary that drops
    # the temporary lock guard before the shootdown starts.
    adapters = {
        "defer_retire": """if !crate::tlb_retire::enqueue_table(&mut RETIRE.lock(), table, level) {
            LEAKED.fetch_add(1, Ordering::Relaxed);
        }""",
        "drain_retired": """let (list, n) = crate::tlb_retire::take_pending(&mut RETIRE.lock());
            if n == 0 { return; }
            let ack = crate::tlb::flush_all_cpus();
            if let Some(batch) = crate::tlb_retire::release_batch(&list, n, ack) {
                for &(t, level) in batch { destroy(&mut Hardware, t, level); }
            } else { LEAKED.fetch_add(n as u64, Ordering::Relaxed); }""",
    }
    for name, expected in adapters.items():
        bodies = [src[src.index("{", a)+1:b] for fn, a, b in spans if fn == name and not test_region(src, a)]
        if len(bodies) != 1 or bodies[0].split() != expected.split():
            errs.append(f"{name}: review detached table snapshot, flush, and release adapter")
    errs += check_fork(src, by)
    for fn, prim in BATCHED.items():
        if fn not in by:
            errs.append(f"batched path `{fn}` missing")
            continue
        a, b = by[fn]
        body = src[a:b]
        c, f = body.find(prim), FLUSH.search(body)
        if c < 0 or f is None or not c < f.start():
            errs.append(f"`{fn}`: chunk shootdown not after its leaf clears")
    # Stale leaves: the ticket is drawn after the clear, the ack ticket before
    # its flush (may_retire then requires leaf_seq < ack_seq).
    if "unmap_4k_stale" in by:
        a, b = by["unmap_4k_stale"]
        body = src[a:b]
        c, t = body.find("walk::unmap_4k_entry_in("), body.find("stale_tick()")
        if not 0 <= c < t:
            errs.append("unmap_4k_stale draws its ticket before clearing the leaf")
    if "flush_stale" in by:
        a, b = by["flush_stale"]
        body = src[a:b]
        f = FLUSH.search(body)
        if f is None or not 0 <= body.find("super::stale_tick()") < f.start():
            errs.append("flush_stale draws its ack ticket after the flush began")
    return errs


# Fork CoW / teardown decisions run through Verus `fork_plan` (the CoW
# rule `freeze_gate::ImgSt` assumes): (fn, required calls, forbidden text).
FORK = {
    "share_tree": (["root_slot(i, m.entry(src, i)) == RootSlot::Reject", "RootSlot::Kernel(k)", "match root_slot(i, e)", "m.cow_share(e & ADDRESS)", "crate::pt_share::shared_link(e)"], ["& !FLAG_USER", "FLAG_HUGE"]),
    "clone_tree": (["root_slot(i, m.entry(src, i)) == RootSlot::Reject", "RootSlot::Kernel(k)"], ["& !FLAG_USER"]),
    "destroy": (["fork_plan::destroy_entry(level, i, m.entry(table, i))", "if !m.cow_put(a) {"], ["is_shared_link", "leaf_live", "FLAG_SHARED"]),
    "populate_slot": (["while cow_candidate(e) && m.cow_share(e & ADDRESS)", "m.cow_mark(src, i, e)"], []),
    "cow_fault": (["match cow_break_step(e, shared)", "cow_break_commit(va, old, "], ["flush_tlb(", "dealloc_frame(PhysFrame::from_cleared_leaf"]),
    "cow_mark": (["let marked = cow_mark_entry(expect);"], []),
}
OWN = re.compile(r"\bfn (cow_mark_entry|cow_candidate|cow_break_step|cow_break_entry|is_alias_leaf|root_slot|destroy_entry)\b")


def check_fork(src, by):
    errs = []
    if not re.search(r'#\[path = "fork_plan\.rs"\]\s*pub\(crate\) mod fork_plan;', src):
        errs.append("paging.rs does not compile the verified fork_plan.rs")
    if not re.search(r"pub use fork_plan::\{\s*CowStep, cow_break_entry, cow_break_step, cow_candidate, cow_mark_entry, is_alias_leaf,?\s*\};", src):
        errs.append("paging.rs CoW decisions are not the verified fork_plan ones")
    for m in OWN.finditer(src):
        errs.append(f"paging.rs redefines `{m.group(1)}` outside verified fork_plan")
    spans = [x for x in fn_spans(src) if not test_region(src, x[1])]
    # G18: the bit-preservation postcondition in fork_plan applies to the
    # word used to compute the proposal. A plain store or a second load for
    # the expected value can overwrite hardware A/D changes. The ForkMemory
    # default implementation is not the hardware implementation.
    def compact(name):
        return [re.sub(r"//[^\n]*|\s+", "", src[a:b]) for n, a, b in spans if n == name]

    mark = "slot.compare_exchange(expect,marked,Ordering::AcqRel,Ordering::Acquire).map(|_|marked)"
    if sum(body.endswith(mark) for body in compact("cow_mark")) != 1:
        errs.append("hardware cow_mark must CAS against the exact word it marked")
    install = "slot.compare_exchange(e,ne,Ordering::AcqRel,Ordering::Acquire).is_ok()"
    if sum(install in body for body in compact("cow_fault")) != 1:
        errs.append("CoW break must CAS against the observed leaf")
    if not any("Err(now)=>{m.free(e&ADDRESS);e=now;}" in body for body in compact("populate_slot")):
        errs.append("lost CoW mark CAS must release the old reference and retry the new entry")
    for fn, (need, forbid) in FORK.items():
        bodies = [src[a:b] for n, a, b in spans if n == fn]
        if not bodies:
            errs.append(f"fork path `{fn}` missing")
        # `cow_fault` has a hosted stub (no paging); every other path must
        # decide in every definition (both `cow_mark` impls).
        need_in = [b for b in bodies if "CowFault::NotCow\n    }" not in b] if fn == "cow_fault" else bodies
        if fn == "cow_fault" and len(need_in) != 1:
            errs.append("expected exactly one paging `cow_fault`")
        for body in need_in:
            for r in need:
                if r not in body:
                    errs.append(f"`{fn}` does not run `{r}` (verified fork_plan decision)")
        for body in bodies:
            for f in forbid:
                if f in body:
                    errs.append(f"`{fn}` decides with raw `{f}` instead of fork_plan")
    return errs


MUTANTS = [
    ("ordinary unmap returns a released token", "hands_out_shared(e).then_some(Unmapped::Shared)", "hands_out_shared(e).then_some(Unmapped::Shared(f))"),
    ("deferred unmap returns a released token", "hands_out_shared(leaf.entry).then_some(Unmapped::Shared)", "hands_out_shared(leaf.entry).then_some(Unmapped::Shared(f))"),
    ("unmap_4k_entry bypasses the cache marker guard",
     "super::hands_out_shared(e).then_some(Unmapped::Shared)", "Some(Unmapped::Shared)"),
    ("unmap_4k_entry checks the frame address instead of the entry",
     "super::hands_out_shared(e)", "super::hands_out_shared(a)"),
    ("retire_stale bypasses the cache marker guard",
     "super::hands_out_shared(leaf.entry).then_some(Unmapped::Shared)", "Some(Unmapped::Shared)"),
    ("retire_stale checks the frame address instead of the entry",
     "super::hands_out_shared(leaf.entry)", "super::hands_out_shared(a)"),
    ("retire_stale bypasses the stale gate", STALE_CALL, "super::reclaim_leaf(leaf.entry, true)"),
    ("retire_stale fabricates success", STALE_CALL, STALE_CALL.replace("ack.ok", "true")),
    ("retire_stale substitutes leaf root", STALE_CALL, STALE_CALL.replace("ack.root", "leaf.root")),
    ("retire_stale substitutes ack ticket", STALE_CALL, STALE_CALL.replace("leaf.seq", "ack.seq")),
    ("map_4k_shm releases on a raw ack after its gate",
     "        if release {\n            release_leaf(old);\n        }\n        Ok(())\n    }\n\n    /// Return private ownership or a cache marker",
     "        if release || flush_tlb(vaddr) {\n            release_leaf(old);\n        }\n        Ok(())\n    }\n\n    /// Return private ownership or a cache marker"),
    ("protect hands shared leaves to CoW break on a raw ack",
     "            if crate::tlb_retire::may_release(true, ok) {\n                for &(va, e, broken)",
     "            if ok {\n                for &(va, e, broken)"),
    ("new ungated free path",
     "    pub fn active_pml4() -> u64 {",
     "    pub fn sneaky(e: u64) {\n        mm::dealloc_frame(PhysFrame::from_cleared_leaf(e));\n    }\n\n    pub fn active_pml4() -> u64 {"),
    ("map_4k_borrowed returns the replaced leaf without its gate",
     "        if !release {\n            // Stale",
     "        if false {\n            // Stale"),
    ("unmap_4k_entry clears outside the verified order",
     "        // Never hand back a frame another CPU may still reach: leak it.\n        let (e, rc)",
     "        let _ = walk::unmap_4k_entry_in(&mut ActiveTables, read_cr3(), vaddr);\n        let (e, rc)"),
    ("map_4k_shm shoots down before the clear",
     "                        FLAG_SHARED | FLAG_SHM,\n                    )\n                })\n            }),",
     "                        FLAG_SHARED | FLAG_SHM,\n                    )\n                })\n            }),\n            _pre: flush_tlb(vaddr),"),
    ("adapter shoots down another address",
     "            flush_tlb(self.vaddr)",
     "            flush_tlb(0)"),
    ("map_4k_borrowed bypasses retire_replaced",
     "let (old, release) = crate::tlb_retire::retire_replaced(&mut LeafAt {",
     "let (old, release) = crate::tlb_retire::retire_replaced_unchecked(&mut LeafAt {"),
    ("batched unmap flushes before clearing",
     "        let mut cleared = [(0u64, 0u64); CHUNK];",
     "        let _ = flush_active_user_cpus(start, pages);\n        let mut cleared = [(0u64, 0u64); CHUNK];"),
    ("stale ticket drawn before the clear",
     "            return None;\n        }\n        let e = {\n            let _g = pt_share_hw::private_path(root, vaddr).ok()?;\n            walk::unmap_4k_entry_in(&mut ActiveTables, root, vaddr)?\n        };\n        Some(super::StaleLeaf {\n            entry: e,\n            root,\n            seq: super::stale_tick(),",
     "            return None;\n        }\n        let t = super::stale_tick();\n        let e = {\n            let _g = pt_share_hw::private_path(root, vaddr).ok()?;\n            walk::unmap_4k_entry_in(&mut ActiveTables, root, vaddr)?\n        };\n        Some(super::StaleLeaf {\n            entry: e,\n            root,\n            seq: t,"),
    ("table drain filters kernel-only CPUs", "let ack = crate::tlb::flush_all_cpus();", "let ack = crate::tlb::flush_all_cpus_scoped(true);"),
    ("defer_retire loses table level", "enqueue_table(&mut RETIRE.lock(), table, level)", "enqueue_table(&mut RETIRE.lock(), table, 1)"),
    ("drain_retired fabricates successful ack", "release_batch(&list, n, ack)", "release_batch(&list, n, true)"),
    ("drain_retired frees the live queue, not its snapshot",
     "                for &(t, level) in batch {",
     "                for &(t, level) in &RETIRE.lock().0[..n] {"),
    ("drain_retired flushes one page instead of every CPU",
     "let ack = crate::tlb::flush_all_cpus();",
     "let ack = crate::tlb::flush_page_scoped(0, true);"),
    ("drain_retired keeps the drained entries queued",
     "crate::tlb_retire::take_pending(&mut RETIRE.lock())",
     "*RETIRE.lock()"),
    ("drain_retired destroys before the flush",
     "            if n == 0 {\n                return;\n            }\n",
     "            if n == 0 {\n                return;\n            }\n            for &(t, level) in &list[..n] {\n                destroy(&mut Hardware, t, level);\n            }\n"),
    ("destroy_user_pml4 drops its gate",
     "        if !crate::tlb_retire::retire_tree(&mut RootAt { root })? {",
     "        if !crate::tlb::flush_all_cpus() {"),
    ("RootAt clear accepts the active root",
     "            if self.root == read_cr3()\n",
     "            if false\n"),
    ("RootAt clear ignores roots loaded on other CPUs",
     "            if !crate::tlb::root_unloaded_everywhere(self.root) {",
     "            if false {"),
    ("write_cr3 stops recording its root",
     "            crate::tlb::note_loaded(pml4_phys & ADDR_MASK);\n",
     ""),
    ("RootAt shootdown skips other CPUs",
     "            crate::tlb::flush_all_cpus()\n",
     "            true\n"),
    ("CoW commit frees without retire_replaced",
     "        let (_, release) = crate::tlb_retire::retire_replaced(&mut LeafAt {\n            vaddr,\n            clear: Some(|| install(vaddr)),\n        })?;",
     "        let release = install(vaddr).is_ok() && flush_tlb(vaddr);"),
    ("fork copies a kernel-half slot without root_slot",
     "            if let super::fork_plan::RootSlot::Kernel(k) =\n                super::fork_plan::root_slot(i, m.entry(src, i))\n            {\n                m.set(dst, i, k);",
     "            if m.entry(src, i) & FLAG_PRESENT != 0 {\n                m.set(dst, i, m.entry(src, i) & !FLAG_USER);"),
    ("teardown decides by raw bits",
     "                match super::fork_plan::destroy_entry(level, i, m.entry(table, i)) {",
     "                let _ = leaf_live(0);\n                match super::fork_plan::destroy_entry(level, i, m.entry(table, i)) {"),
    ("teardown descends into a still-shared table",
     "                        if !m.cow_put(a) {",
     "                        if { m.cow_put(a); true } {"),
    ("CoW mark bypasses cow_mark_entry",
     "            let marked = cow_mark_entry(expect);\n            // SAFETY",
     "            let marked = expect & !FLAG_WRITABLE;\n            // SAFETY"),
    ("CoW mark compares a fresh load to a stale proposal",
     "slot.compare_exchange(expect, marked,", "slot.compare_exchange(slot.load(Ordering::Acquire), marked,"),
    ("CoW break compares a fresh load to a stale proposal",
     "slot.compare_exchange(e, ne,", "slot.compare_exchange(slot.load(Ordering::Acquire), ne,"),
    ("failed mark retries without the observed dirty bit",
     "m.free(e & ADDRESS);\n                            e = now;",
     "m.free(e & ADDRESS);\n                            e = now & !0x40;"),
    ("local unverified CoW decision",
     "/// Outcome of [`cow_fault`].",
     "pub const fn cow_break_step(e: u64) -> u64 { e }\n/// Outcome of [`cow_fault`]."),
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
