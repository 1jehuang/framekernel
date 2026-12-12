#!/usr/bin/env python3
"""Call-site completeness for the Verus allocation-side refinement (FA-1/2/4).

`crates/hal/src/frame_tlb_model.rs` proves (`refine_pop`,
`refine_take_free`, `refine_carve`, `refine_scrub`) that the production issue
decisions `frame_stack::pop`, `frame_bitmap::take_free` + `frame_addr`,
`frame_bump::carve` only issue a frame when the model's `Alloc` step is
enabled (the frame is free, uncached, and leaves the pool) and that
`frame_scrub::scrub_span` is the model's `Scrub` before any `Use`/`Map`.
That only covers production if every frame the allocator mints comes from
those decisions and every exposure path scrubs. This script checks
`crates/hal/src/mm.rs` (the only file that can name `FRAME_ALLOC` and
`PhysFrame::from_raw`), outside its test/kani modules:

* ISSUE: in `FrameAllocator::alloc_frame`/`alloc_contiguous`, every
  `PhysFrame::from_raw(x)` mints a bare variable bound by a verified
  decision earlier in the same function (`take_free` + `frame_addr`, `pop`,
  `carve`), with no inline arithmetic;
* every other `PhysFrame::from_raw(` sits in an EXEMPT function (does not
  issue a new frame; the named re-mint constructors `from_cleared_leaf`,
  `placeholder`, `forged_for_selftest` are policed by check-frame-mints.sh);
* every allocator issue call (`.alloc_frame()`, `.alloc_charged_to(`,
  `.alloc_charged()`, `.alloc_contiguous(`, `.reserve_contiguous(`) is in
  a DELEGATE method (calls back into an ISSUE method, returns its token
  unchanged), in a SCRUBBED entry (passes the result through
  `scrub_before_exposure(issued, ...)`, whose body is the verified
  `scrub_span`), or in BOOT (kernel-only metadata, reason given);
* `scrub_before_exposure` itself calls `frame_scrub::scrub_span`;
* `refine_joint_release`'s bucketed DMA check precedes pool mutation on
  single-frame free, and only the last deferred unpin retries that free;
* every table row still matches a function (no stale rows).

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MM = "crates/hal/src/mm.rs"

ISSUE = {
    "alloc_frame": [
        (r"let addr = crate::frame_bitmap::frame_addr\(", r"crate::frame_bitmap::take_free\("),
        (r"Some\(addr\) = crate::frame_stack::pop\(", None),
    ],
    "alloc_contiguous": [(r"Some\(addr\) = crate::frame_bump::carve\(", None)],
}
DELEGATE = {"alloc_charged", "alloc_charged_to", "reserve_contiguous"}
# Free functions; their names repeat the methods but they are the public entries.
SCRUBBED = {"alloc_frame", "alloc_frame_charged", "alloc_contiguous"}
BOOT = {
    "init": "boot: kernel heap reserve and allocator metadata (bitmap, summary, charge, "
    "owner, dmaguard, SHM, CoW tables), each initialized in place by its owner and never "
    "mapped to user space",
}
EXEMPT = {
    "shared_dec": "last reference of a shared frame returned to the allocator (free side)",
    "enable_bitmap": "boot: recycle-stack frames migrated into the bitmap via try_dealloc_frame (free side)",
    "dma_unpin": "deferred free after the last DMA unpin (free side)",
    "scrub": "scrubber adapter of scrub_before_exposure: a borrowed view of the span being zeroed",
    "dma_pin_selftest": "boot selftest probing that a stale pin of a freed address is refused",
}

ISSUE_CALL = re.compile(
    r"\.(alloc_frame\(\)|alloc_charged_to\(|alloc_charged\(\)|alloc_contiguous\(|reserve_contiguous\()"
)


def fn_spans(src):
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


def strip_comments(src):
    return re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), src)


def production(src):
    """Cut test and kani modules (everything from the `#[cfg(test)] mod tests`)."""
    k = src.find("#[cfg(test)]\nmod tests")
    return src[:k] if k >= 0 else src


def in_impl(src, pos):
    """Name of the top-level `impl X` block containing `pos`, else None."""
    for m in re.finditer(r"^impl(?:<[^>]*>)?\s+(?:[\w:]+\s+for\s+)?(\w+)[^{]*\{", src, re.M):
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
            return m.group(1)
    return None


# Exact bodies except for the deallocation prefix: later CoW/pool checks
# can still refuse the release. fn_spans excludes the closing brace.
RELEASE = {
    'try_dealloc_frame_inner': '''
        if frame.addr % PAGE_SIZE != 0 { return false; }
        if crate::dma_pins::defer_free_b(
            &mut self.dma_pins, self.pins_hw, &self.pin_buckets, frame.addr,
        ) { return false; }
    ''',
    'try_dealloc_frame': '''
        let addr = frame.addr;
        let freed = self.try_dealloc_frame_inner(frame);
        if freed { crate::dmaguard::on_free(addr); }
        freed
    ''',
    'dma_unpin': '''
        match crate::dma_pins::unpin_b(
            &mut self.dma_pins, self.pins_hw, &mut self.pin_buckets, addr,
        ) {
            crate::dma_pins::Unpin::NotPinned => false,
            crate::dma_pins::Unpin::Held => true,
            crate::dma_pins::Unpin::Released { deferred } => {
                if deferred { self.try_dealloc_frame(PhysFrame::from_raw(addr)); }
                true
            }
        }
    ''',
}


def check(src):
    src = production(strip_comments(src))
    errs = []
    spans = fn_spans(src)
    used = set()
    seen_issue = set()
    for name, a, b in spans:
        body = src[a:b]
        imp = in_impl(src, a)
        method = imp == "FrameAllocator"
        if method and name in RELEASE:
            used.add('release:' + name)
            actual = ''.join(body.split('{', 1)[1].split())
            expected = ''.join(RELEASE[name].split())
            if not (actual.startswith(expected) if name == 'try_dealloc_frame_inner' else actual == expected):
                errs.append(f'{name}: DMA deferral or release wiring changed')
        # Nested fns are reported by their own span; skip outer duplicates.
        mints = [m for m in re.finditer(r"PhysFrame::from_raw\(([^)]*)\)", body)]
        inner = [(n, x, y) for (n, x, y) in spans if a < x and y <= b]
        def nested(off):
            return any(x <= a + off < y for (_, x, y) in inner)
        mints = [m for m in mints if not nested(m.start())]
        if mints:
            if method and name in ISSUE:
                seen_issue.add(name)
                for m in mints:
                    arg = m.group(1).strip()
                    if not re.fullmatch(r"[a-z_][a-z0-9_]*", arg):
                        errs.append(f"{name}: from_raw({arg}) mints a computed address, not a verified decision")
                        continue
                    pre = body[: m.start()]
                    ok = False
                    for bind, need in ISSUE[name]:
                        if re.search(bind.replace("addr", arg), pre) and (need is None or re.search(need, pre)):
                            # The nearest binding of `arg` before the mint must be this decision.
                            binds = list(re.finditer(rf"\b(?:let\s+{arg}\s*=|Some\({arg}\)\s*=)", pre))
                            if binds and re.match(bind.replace("addr", arg), pre[binds[-1].start():]):
                                ok = True
                    if not ok:
                        errs.append(f"{name}: from_raw({arg}) not bound by a verified issue decision")
            elif name in EXEMPT:
                used.add(name)
            else:
                errs.append(f"{name}: PhysFrame::from_raw outside ISSUE/EXEMPT (unverified frame mint)")
        for m in ISSUE_CALL.finditer(body):
            if nested(m.start()):
                continue
            if method and (name in DELEGATE or name in ISSUE):
                used.add("delegate:" + name) if name in DELEGATE else None
                continue
            if not method and name in SCRUBBED:
                tail = body[m.start():]
                if not re.search(r"let issued = FRAME_ALLOC\.lock\(\)\.", body) or "scrub_before_exposure(issued," not in tail:
                    errs.append(f"{name}: issued frame returned without scrub_before_exposure")
                used.add("scrubbed:" + name)
                continue
            if name in BOOT:
                used.add("boot:" + name)
                continue
            errs.append(f"{name}: allocator issue call outside DELEGATE/SCRUBBED/BOOT")
        if name == "scrub_before_exposure":
            used.add("scrub_def")
            if "crate::frame_scrub::scrub_span(" not in body:
                errs.append("scrub_before_exposure: does not run the verified frame_scrub::scrub_span")
    for n in RELEASE:
        if 'release:' + n not in used:
            errs.append(f'missing DMA release gate {n}')
    for n in ISSUE:
        if n not in seen_issue:
            errs.append(f"stale ISSUE row {n}: no mint found")
    for n in DELEGATE:
        if "delegate:" + n not in used:
            errs.append(f"stale DELEGATE row {n}")
    for n in SCRUBBED:
        if "scrubbed:" + n not in used:
            errs.append(f"stale SCRUBBED row {n}")
    for n in BOOT:
        if "boot:" + n not in used:
            errs.append(f"stale BOOT row {n}")
    for n in EXEMPT:
        if n not in used:
            errs.append(f"stale EXEMPT row {n}")
    if "scrub_def" not in used:
        errs.append("scrub_before_exposure missing")
    return errs


MUTANTS = [
    ('allow free while DMA pinned', 'if crate::dma_pins::defer_free_b(', 'if !crate::dma_pins::defer_free_b('),
    ('defer a different frame', '&self.pin_buckets,\n            frame.addr,', '&self.pin_buckets,\n            0,'),
    ('clear exclusion tags on refusal', 'if freed {\n            crate::dmaguard::on_free(addr);',
     'if true {\n            crate::dmaguard::on_free(addr);'),
    ('free on ordinary unpin', 'if deferred {\n                    self.try_dealloc_frame',
     'if true {\n                    self.try_dealloc_frame'),
    ("bitmap address computed inline",
     "let addr = crate::frame_bitmap::frame_addr(self.bitmap_base, i, bit);",
     "let addr = self.bitmap_base + (i as u64 * 64 + bit) * PAGE_SIZE;"),
    ("stack mint bypasses pop",
     "return Some(PhysFrame::from_raw(addr));\n        }\n        self.alloc_contiguous(1)",
     "return Some(PhysFrame::from_raw(self.recycled[0]));\n        }\n        self.alloc_contiguous(1)"),
    ("public alloc_frame skips the scrub",
     "scrub_before_exposure(issued, 1, zero_frame).ok()\n}\n\n/// Charge domain",
     "issued.ok()\n}\n\n/// Charge domain"),
    ("charged entry skips the scrub",
     "let issued = FRAME_ALLOC.lock().alloc_charged_to(d);\n    scrub_before_exposure(issued, 1, zero_frame)",
     "FRAME_ALLOC.lock().alloc_charged_to(d)"),
    ("scrub_before_exposure stops calling the verified loop",
     "crate::frame_scrub::scrub_span(&mut Each(&mut scrub), head.addr, count);",
     "scrub(head);"),
    ("new unscrubbed issue path",
     "/// Return one 4 KiB physical frame to the global allocator.",
     "pub fn alloc_raw() -> Option<PhysFrame> {\n    FRAME_ALLOC.lock().alloc_frame()\n}\n\n/// Return one 4 KiB physical frame to the global allocator."),
    ("unverified mint in a new method",
     "    /// Allocate `count` contiguous 4 KiB physical frames.",
     "    pub fn steal(&mut self) -> PhysFrame {\n        PhysFrame::from_raw(self.bitmap_base)\n    }\n\n    /// Allocate `count` contiguous 4 KiB physical frames."),
]


def main():
    src = (ROOT / MM).read_text()
    errs = check(src)
    for e in errs:
        print(f"verify-frame-alloc-sites: {MM}: {e}")
    if errs:
        return 1
    print("verify-frame-alloc-sites: OK (every mint is a verified decision, every exposure scrubbed)")
    if "--mutants" in sys.argv:
        bad = 0
        for what, old, new in MUTANTS:
            if old not in src:
                print(f"verify-frame-alloc-sites: mutant '{what}' does not apply (stale)")
                bad = 1
                continue
            if check(src.replace(old, new, 1)):
                print(f"verify-frame-alloc-sites: mutant killed: {what}")
            else:
                print(f"verify-frame-alloc-sites: mutant SURVIVED: {what}")
                bad = 1
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
