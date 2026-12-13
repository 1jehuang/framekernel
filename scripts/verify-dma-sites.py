#!/usr/bin/env python3
"""Call-site completeness for the Verus DMA isolation proof (IO-2/IO-3, DMA-1).

`crates/hal/src/dma_isolation.rs` proves `iso` (every frame a device can
reach is pinned and owned by that device's domain) is preserved by
`iommu::map_dma` / `iommu::unmap_dma`, given their decision functions
`unpin_after_failed_map` / `unpin_after_unmap`. That covers production only
if nothing else pins, unpins, or writes IOMMU translations. Checked here over
every production file of `crates/hal/src` and `crates/kernel/src`
(`*_proofs.rs`, `*_tests.rs` and `cfg(test|kani)` modules excluded):

* `dma_unpin(` is called only by `map_dma` and `unmap_dma`, each time in
  the same condition as its dma_isolation gate, and `unmap_dma` feeds the
  gate the result of its own `hw::unmap` (not a constant);
* `dma_pin(` is called only by `map_dma`, before `hw::map`;
* `hw::map(` / `hw::unmap(` (the only entries into the IOMMU tables for
  tenant/driver frames) are called only by `map_dma` / `unmap_dma`;
* `space.map(` / `.clear(` / `.release(` / `.revoke_after(` sit only in
  `hw::map` / `hw::unmap`, or install firmware-reserved unity/RMRR regions
  at attach (EXEMPT, never allocator frames), and each such firmware
  site is preceded in its function by the `mm::firmware_range_excluded`
  gate whose refusal returns before the map (Kani DMA-5:
  `firmware_reserved_ranges_never_issued`);
* the frame allocator's DMA pin table (`dma_pins`, `pin_buckets`,
  `pins_hw`) is never indexed, iterated or assigned directly: only the Verus
  `dma_pins::{find_b, pin_b, unpin_b, defer_free_b}` operations touch it;
* global pin, unpin, pin query and single/bulk free wrappers forward their
  original arguments unchanged under `FRAME_ALLOC.lock()`;
* every table row still matches a call (no stale rows).

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IOMMU = "crates/hal/src/iommu.rs"
E1000 = "crates/hal/src/e1000.rs"
MM = "crates/hal/src/mm.rs"
GUARD = "crates/hal/src/dmaguard.rs"
PAGING = "crates/hal/src/paging.rs"

# sink regex -> {(file, fn): reason}
ALLOWED = {
    r"\bdma_unpin\(": {
        (IOMMU, "map_dma"): "gate:unpin_after_failed_map(",
        (IOMMU, "unmap_dma"): "gate:unpin_after_unmap(",
        (MM, "dma_unpin"): "wrapper: FrameAllocator::dma_unpin",
        (MM, "dma_pin_selftest"): "selftest frames are never mapped to a device",
        (MM, "dma_user_exclusion_selftest"): "selftest frames are never mapped to a device",
    },
    r"\bdma_pin\(": {
        (IOMMU, "map_dma"): "pin before hw::map",
        (MM, "dma_pin"): "wrapper: FrameAllocator::dma_pin",
        (MM, "dma_pin_selftest"): "selftest frames are never mapped to a device",
        (MM, "dma_user_exclusion_selftest"): "selftest frames are never mapped to a device",
    },
    r"\bhw::map\(": {(IOMMU, "map_dma"): "after dma_pin"},
    r"\bhw::unmap\(": {(IOMMU, "unmap_dma"): "result feeds unpin_after_unmap"},
    r"\bspace\s*\.\s*map\(": {
        (IOMMU, "map"): "hw::map (reached only from map_dma)",
        (IOMMU, "amd_attach"): "firmware IVMD unity block, never an allocator frame",
        (IOMMU, "vtd_build"): "firmware RMRR block, never an allocator frame",
    },
    r"\bspace\s*\.\s*(?:clear|release)\(": {(IOMMU, "map"): "failed-map rollback (plan::map_flush_end)"},
    r"\bspace\s*\.\s*revoke_after\(": {(IOMMU, "unmap"): "hw::unmap (reached only from unmap_dma)"},
    # The allocator's DMA pin table and bucket filter change and are read only
    # through the Verus `dma_pins` operations (find_b/pin_b/unpin_b/defer_free_b).
    r"\b(?:dma_pins|pin_buckets)\s*\[": {},
    r"\.\s*(?:dma_pins|pin_buckets)\s*\.\s*(?:iter|iter_mut|get|get_mut|fill|copy_from_slice)\(": {},
    r"\bpins_hw\s*(?:[+\-]?=)(?!=)": {},
}


def fn_spans(src):
    out = []
    for m in re.finditer(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^{;]*?>)?\s*\(", src):
        i = src.find("{", m.end())
        semi = src.find(";", m.end())
        if i < 0 or (0 <= semi < i):
            continue
        depth, j = 0, i
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.group(1), m.start(), j))
    return out


def test_spans(src):
    out = []
    pat = r"#\[cfg\((?:test|kani|any\(test, ?kani\))\)\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{"
    for m in re.finditer(pat, src):
        depth, j = 0, m.end() - 1
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out.append((m.start(), j))
    return out


def files():
    for d in ("crates/hal/src", "crates/kernel/src"):
        for p in sorted((ROOT / d).rglob("*.rs")):
            n = p.name
            if n.endswith("_proofs.rs") or n.endswith("_tests.rs") or n == "proofs.rs":
                continue
            yield str(p.relative_to(ROOT))


def strip_comments(src):
    return re.sub(r"//[^\n]*", lambda m: " " * len(m.group(0)), src)


def user_claims(raw):
    """Tripwire for the five direct leaf adapters, not a PTE refinement proof."""
    src = strip_comments(raw)
    spans = [(name, ' '.join(src[a:b].split())) for name, a, b in fn_spans(src)]
    frame = ('if flags.0 & FLAG_USER != 0 && crate::dmaguard::claim_user(frame.addr()) '
             '== crate::dmaguard::Claim::Conflict { return Err("user mapping of a DMA-pinned frame"); }')
    cow = ('if crate::dmaguard::claim_user(new.addr()) != crate::dmaguard::Claim::Ok '
           '{ mm::dealloc_frame(new); return CowFault::NoMemory; }')
    scratch = ('if crate::dmaguard::claim_user(pa) != crate::dmaguard::Claim::Ok '
               '{ mm::dealloc_frame(f); return Err("KPTI selftest user frame refused"); }')
    sites = [
        ('map_4k_borrowed', frame, 'walk::map_4k_in(&mut TenantTables'),
        ('map_4k_shared', frame, 'walk::map_4k_soft_in( &mut TenantTables'),
        ('map_4k_shm', frame, 'walk::map_4k_soft_in( &mut TenantTables'),
        ('cow_fault', cow, 'match install(v, e, ne, Some(new.addr()))'),
        ('selftest', scratch, 'walk::map_4k_in(&mut ActiveTables, root, va, pa, PageFlags::USER_RW)'),
    ]
    errors = []
    for name, gate, sink in sites:
        bodies = [body for fn, body in spans if fn == name and sink in body]
        if len(bodies) != 1 or bodies[0].count(sink) != 1 or gate not in bodies[0].split(sink)[0]:
            errors.append(f'{PAGING}: review user exclusion before {name} publication')
    return errors


def deferred_release(raw):
    """Check locked forwarding separately from same-named allocator methods."""
    src = strip_comments(raw)
    wrappers = {
        'dma_pin': 'fn dma_pin(frame: &PhysFrame) -> bool { FRAME_ALLOC.lock().dma_pin(frame) }',
        'dma_unpin': 'fn dma_unpin(addr: u64) -> bool { FRAME_ALLOC.lock().dma_unpin(addr) }',
        'is_dma_pinned': 'fn is_dma_pinned(addr: u64) -> bool { FRAME_ALLOC.lock().is_dma_pinned(addr) }',
        'dealloc_frame': 'fn dealloc_frame(frame: PhysFrame) { FRAME_ALLOC.lock().dealloc_frame(frame); }',
        'dealloc_frames': ('fn dealloc_frames(frames: impl IntoIterator<Item = PhysFrame>) -> usize '
                           '{ FRAME_ALLOC.lock().dealloc_frames(frames) }'),
    }
    forwarded = {name: [] for name in wrappers}
    actual = []
    for name, a, b in fn_spans(src):
        if name not in wrappers and name != 'try_dealloc_frame':
            continue
        body = ' '.join(src[a:b+1].split())
        if name in wrappers and not re.match(r'fn \w+\(\s*&(?:mut )?self\b', body):
            forwarded[name].append(body)
        elif name in ('dma_unpin', 'try_dealloc_frame'):
            actual.append(body)
    errors = [f'{MM}: review FRAME_ALLOC.lock() forwarding in `{name}`'
              for name, expected in wrappers.items() if forwarded[name] != [expected]]
    expected = [
        ('fn dma_unpin(&mut self, addr: u64) -> bool { match crate::dma_pins::unpin_b( '
         '&mut self.dma_pins, self.pins_hw, &mut self.pin_buckets, addr, ) { '
         'crate::dma_pins::Unpin::NotPinned => false, crate::dma_pins::Unpin::Held => true, '
         'crate::dma_pins::Unpin::Released { deferred } => { if deferred { '
         'self.try_dealloc_frame(PhysFrame::from_raw(addr)); } true } } }'),
        ('fn try_dealloc_frame(&mut self, frame: PhysFrame) -> bool { let addr = frame.addr; '
         'let freed = self.try_dealloc_frame_inner(frame); if freed { crate::dmaguard::on_free(addr); } freed }'),
    ]
    if sorted(actual) != sorted(expected):
        errors.append(f'{MM}: review locked deferred release and tag clear')
    return errors


def check(srcs):
    errs, seen = user_claims(srcs[PAGING]), set()
    # Source tripwire, not a proof of device event semantics. Drain all
    # records, but neither backend may credit a peer's event to a probe.
    # Pin the complete volatile adapter, including the submitted index,
    # initialization of DD, bounded wait and timeout-before-recycle order.
    from hashlib import sha256
    nic = strip_comments(srcs[E1000])
    probes = [' '.join(nic[a:b+1].split()) for name, a, b in fn_spans(nic)
              if name == 'stale_dma_probe' and 'poll_faults' in nic[a:b+1]]
    if len(probes) != 1 or sha256(probes[0].encode()).hexdigest() != (
            'dc33729a1ab99215f6a33e7c50c2a5628466aead93e912e4b2ab964d3399770f'):
        errs.append('review e1000 TX probe completion and quarantine')
    for name, refusal in [('transmit', 'Err("e1000 TX quarantined")'), ('tx_ready', 'false')]:
        bodies = [' '.join(nic[a:b+1].split()) for fn, a, b in fn_spans(nic)
                  if fn == name and 'self.tx_next' in nic[a:b+1]]
        if len(bodies) != 1 or not bodies[0].partition('{')[2].strip().startswith(
                'if self.quarantined_tx.is_some() { return ' + refusal + '; }'):
            errs.append('review e1000 TX quarantine: ' + name)
    if nic.count('self.quarantined_tx') != 4:
        errs.append('review e1000 TX quarantine lifetime')
    fault_src = ' '.join(strip_comments(srcs[IOMMU]).split())
    for required in (
        'hw::poll_faults(Some((source_id(dev.bus, dev.dev, dev.func), page, write)))',
        'return amd_poll_faults(&st, expected);',
        'let (sid, is_write, code) = plan::amd_event_decode(lo);',
        'let sid = hi as u16;',
        'head = (head + 16) % RING_BYTES; n += plan::amd_matches(expected, sid, code) as usize;',
        'w32(u.base, off + 12, 1 << 31); n += plan::vtd_matches(expected, sid, lo & !4095, hi & (1 << 62) == 0) as usize;',
    ):
        if fault_src.count(required) != 1:
            errs.append(f'{IOMMU}: review DMA fault attribution: {required}')
    errs.extend(deferred_release(srcs[MM]))
    for f, raw in srcs.items():
        src = strip_comments(raw)
        spans, tests = None, None
        for pat, allowed in ALLOWED.items():
            for m in re.finditer(pat, src):
                if spans is None:
                    spans, tests = fn_spans(src), test_spans(src)
                pos = m.start()
                if any(a < pos < b for a, b in tests):
                    continue
                line = src.count("\n", 0, pos) + 1
                # `fn dma_pin(` definitions are not calls.
                if re.search(r"\bfn\s*$", src[max(0, pos - 8):pos]):
                    continue
                encl = [x for x in spans if x[1] <= pos <= x[2]]
                name = max(encl, key=lambda x: x[1])[0] if encl else None
                key = (f, name)
                if key not in allowed:
                    errs.append(f"{f}:{line}: `{m.group(0)}` in `{name}` bypasses the Verus dma_isolation decisions")
                    continue
                seen.add((pat, key))
                why = allowed[key]
                if why.startswith("gate:"):
                    ls = src.rfind("\n", 0, pos)
                    prev = src.rfind("\n", 0, ls)
                    window = src[prev:src.find("\n", pos)]
                    if "dma_isolation::" + why[5:] not in window:
                        errs.append(f"{f}:{line}: dma_unpin in `{name}` not conditioned on dma_isolation::{why[5:]}")
    guard = strip_comments(srcs[GUARD])
    user = [' '.join(guard[a:b+1].split()) for n, a, b in fn_spans(guard) if n == 'claim_user']
    if user != ['fn claim_user(addr: u64) -> Claim { match slot(addr) { Some((w, s)) => claim_in(w, s, USER, DMA), None => Claim::Conflict, } }']:
        errs.append('review uncovered user claim refusal')
    coverage = [' '.join(guard[a:b+1].split()) for n, a, b in fn_spans(guard) if n == 'covers_frame']
    if coverage != ['fn covers_frame(addr: u64) -> bool { addr % crate::dmaguard_step::PAGE == 0 && slot(addr).is_some() }']:
        errs.append('review DMA frame coverage decision')
    io = strip_comments(srcs[IOMMU])
    sp = {n: (a, b) for n, a, b in fn_spans(io)}
    if "map_dma" in sp:
        body = io[sp["map_dma"][0]:sp["map_dma"][1]]
        p, h = body.find("dma_pin("), body.find("hw::map(")
        gate = 'if !crate::dmaguard::covers_frame(frame.addr()) { return Err("DMA map without guard coverage"); }'
        if p < 0 or gate not in ' '.join(body[:p].split()):
            errs.append("map_dma must reject missing DMA guard coverage before pinning")
        if p < 0 or h < 0 or p > h:
            errs.append("map_dma no longer pins before hw::map")
    if "unmap_dma" in sp:
        body = io[sp["unmap_dma"][0]:sp["unmap_dma"][1]]
        if not re.search(r"let invalidated = hw::unmap\(", body) or "unpin_after_unmap(invalidated)" not in body:
            errs.append("unmap_dma no longer gates the unpin on its own revocation result")
        if re.search(r"let invalidated = \{[^}]*\btrue\b", body) and "not(all(target_arch" not in body:
            errs.append("unmap_dma treats revocation as complete unconditionally")
    mm = strip_comments(srcs[MM])
    msp = {n: (a, b) for n, a, b in fn_spans(mm)}
    for fn, need in (("pin_slot", "crate::dma_pins::find_b(&self.dma_pins, self.pins_hw, &self.pin_buckets, addr)"),
                     ("coalesce_into_bump", "|a| crate::dma_pins::find_b(pins, hw, buckets, a).is_some()")):
        if fn not in msp or need not in re.sub(r"\s+", " ", mm[msp[fn][0]:msp[fn][1]]):
            errs.append(f"{MM}: `{fn}` no longer asks the pin table only through the Verus find_b")
    for fw in ("amd_attach", "vtd_build"):
        if fw not in sp:
            continue
        body = io[sp[fw][0]:sp[fw][1]]
        g = re.search(r"if !crate::mm::firmware_range_excluded\(r\.base, r\.limit\) \{[^}]*return Err\(", body)
        m = re.search(r"\bspace\s*\.\s*map\(", body)
        if not g or not m or g.start() > m.start():
            errs.append(f"{fw} maps a firmware RMRR/IVMD range without the firmware_range_excluded gate first")
    for pat, allowed in ALLOWED.items():
        for key in allowed:
            if (pat, key) not in seen:
                errs.append(f"stale row {key} for `{pat}`: no call found")
    return errs


MUTANTS = [
    ('e1000 credits old DD', E1000, 'probe_complete(c[12], faults)', 'probe_complete(cur[12], faults)'),
    ('e1000 timeout returns slot', E1000, 'let mut completed = false;', 'let mut completed = true;'),
    ('e1000 timeout releases frame', E1000, 'self.quarantined_tx = Some(f);', 'mm::dealloc_frame(f);'),
    ('e1000 readiness ignores quarantine', E1000, 'if self.quarantined_tx.is_some() {\n            return false;', 'if false {\n            return false;'),
    ('e1000 credits unrelated events', E1000, 'faults += crate::iommu::poll_faults_for(&self.dev, f.addr(), false);', 'faults += crate::iommu::poll_faults();'),
    ('AMD substitutes page fault', IOMMU, 'amd_matches(expected, sid, code)', 'amd_matches(expected, sid, 2)'),
    ('VT-d drops upper address', IOMMU, 'sid, lo & !4095, hi', 'sid, lo & PTE_ADDR_MASK, hi'),
    ('VT-d assumes write', IOMMU, 'hi & (1 << 62) == 0) as usize', 'true) as usize'),
    ('probe loses PCI function', IOMMU, 'hw::poll_faults(Some((source_id(dev.bus, dev.dev, dev.func), page, write)))',
     'hw::poll_faults(Some((source_id(dev.bus, dev.dev, 0), page, write)))'),
    ('AMD probe counts peer faults', IOMMU, 'return amd_poll_faults(&st, expected);',
     'return amd_poll_faults(&st, None);'),
    ('VT-d probe truncates requester', IOMMU, 'let sid = hi as u16;', 'let sid = (hi & 255) as u16;'),
    ('pin wrapper redirects frame', MM, 'FRAME_ALLOC.lock().dma_pin(frame)',
     'FRAME_ALLOC.lock().dma_pin(&PhysFrame::from_raw(frame.addr() + PAGE_SIZE))'),
    ('free wrapper redirects frame', MM, 'FRAME_ALLOC.lock().dealloc_frame(frame);',
     'FRAME_ALLOC.lock().dealloc_frame(PhysFrame::from_raw(frame.addr() + PAGE_SIZE));'),
    ('bulk free wrapper skips first frame', MM, 'FRAME_ALLOC.lock().dealloc_frames(frames)',
     'FRAME_ALLOC.lock().dealloc_frames(frames.into_iter().skip(1))'),
    ('pin query checks neighboring frame', MM, 'FRAME_ALLOC.lock().is_dma_pinned(addr)',
     'FRAME_ALLOC.lock().is_dma_pinned(addr + PAGE_SIZE)'),
    ('pin query ignores locked result', MM, 'FRAME_ALLOC.lock().is_dma_pinned(addr)',
     'FRAME_ALLOC.lock().is_dma_pinned(addr); false'),
    ('unpin wrapper redirects frame', MM, 'FRAME_ALLOC.lock().dma_unpin(addr)',
     'FRAME_ALLOC.lock().dma_unpin(addr + PAGE_SIZE)'),
    ('release skips owner deferral check', MM, 'if deferred {', 'if true {'),
    ('retry frees a neighboring frame', MM, 'if deferred {\n                    self.try_dealloc_frame(PhysFrame::from_raw(addr));',
     'if deferred {\n                    self.try_dealloc_frame(PhysFrame::from_raw(addr + PAGE_SIZE));'),
    ('tag cleared on unsuccessful free', MM, 'if freed {\n            crate::dmaguard::on_free(addr);',
     'if true {\n            crate::dmaguard::on_free(addr);'),
    ("KPTI scratch frame skips user claim", PAGING,
     "if crate::dmaguard::claim_user(pa) != crate::dmaguard::Claim::Ok {", "if false {"),
    ("CoW copy claims old rather than fresh frame", PAGING,
     "crate::dmaguard::claim_user(new.addr())", "crate::dmaguard::claim_user(old)"),
    ("unpublished user mapping admitted", GUARD,
     "claim_in(w, s, USER, DMA),\n        None => Claim::Conflict,",
     "claim_in(w, s, USER, DMA),\n        None => Claim::Ok,"),
    ("uncovered aligned frame accepted",
     GUARD, "&& slot(addr).is_some()", "|| slot(addr).is_some()"),
    ("device grant before exclusion table publication",
     IOMMU, "if !crate::dmaguard::covers_frame(frame.addr()) {", "if false {"),
    ("failed map unpins while the device may still translate",
     IOMMU, "        if crate::dma_isolation::unpin_after_failed_map(still) {\n            crate::mm::dma_unpin(frame.addr());\n        }",
     "        crate::mm::dma_unpin(frame.addr());"),
    ("unmap_dma unpins without the revocation gate",
     IOMMU, "    crate::dma_isolation::unpin_after_unmap(invalidated) && crate::mm::dma_unpin(frame.addr())",
     "    let _ = invalidated;\n    crate::mm::dma_unpin(frame.addr())"),
    ("unmap_dma feeds the gate a constant",
     IOMMU, "unpin_after_unmap(invalidated)", "unpin_after_unmap(true)"),
    ("NVMe retire unpins directly, bypassing unmap_dma",
     "crates/hal/src/nvme.rs", "            && crate::iommu::unmap_dma(dev, &f);",
     "            && crate::mm::dma_unpin(f.addr());"),
    ("driver writes the IOMMU tables directly",
     IOMMU, "    pub(super) fn maps(dev: &PciDevice, frame: u64) -> bool {",
     "    pub(super) fn sneak(st: &mut State, d: &Domain, f: u64) { let _ = st.space.map(d, f, true); }\n    pub(super) fn maps(dev: &PciDevice, frame: u64) -> bool {"),
    ("map_dma installs the translation before pinning",
     IOMMU, "    if !crate::mm::dma_pin(frame) {\n        return Err(\"DMA map of a frame that is not allocated (or pin table full)\");\n    }\n    #[cfg(all(target_arch = \"x86_64\", any(target_os = \"uefi\", target_os = \"none\")))]\n    let r = hw::map(dev, frame.addr(), write);",
     "    #[cfg(all(target_arch = \"x86_64\", any(target_os = \"uefi\", target_os = \"none\")))]\n    let r = hw::map(dev, frame.addr(), write);\n    if !crate::mm::dma_pin(frame) {\n        return Err(\"DMA map of a frame that is not allocated (or pin table full)\");\n    }"),
    ("RMRR installed without the allocator-exclusion gate",
     IOMMU, "                if !crate::mm::firmware_range_excluded(r.base, r.limit) {\n                    return Err(\"IOMMU: RMRR overlaps allocatable RAM; device refused\");\n                }\n",
     ""),
    ("IVMD gate result ignored",
     IOMMU, "                    return Err(\"IOMMU: IVMD block overlaps allocatable RAM; device refused\");",
     "                    let _ = 0;"),
    ("allocator drops a pin bucket count outside dma_pins::unpin_b",
     MM, "    pub fn dma_unpin(&mut self, addr: u64) -> bool {\n",
     "    pub fn dma_unpin(&mut self, addr: u64) -> bool {\n        self.pin_buckets[0] = 0;\n"),
    ("allocator scans the pin table without the verified filter",
     MM, "crate::dma_pins::find_b(pins, hw, buckets, a).is_some()",
     "{ let _ = buckets; pins[..hw].iter().any(|p| p.addr == a) }"),
    ("allocator moves the pin high-water mark by hand",
     MM, "    pub fn is_dma_pinned(&self, addr: u64) -> bool {\n",
     "    pub fn is_dma_pinned(&mut self, addr: u64) -> bool {\n        self.pins_hw = 0;\n"),
    ("RMRR gate checks a constant range",
     IOMMU, "                if !crate::mm::firmware_range_excluded(r.base, r.limit) {\n                    return Err(\"IOMMU: RMRR",
     "                if !crate::mm::firmware_range_excluded(0, 0) {\n                    return Err(\"IOMMU: RMRR"),
]


def ghost_only(src):
    """Verus-only spec files (`#![cfg(verus_keep_ghost)]`): never compiled."""
    return re.search(r"^#!\[cfg\(verus_keep_ghost\)\]", src, re.M) is not None


def main():
    srcs = {f: (ROOT / f).read_text() for f in files()}
    srcs = {f: s for f, s in srcs.items() if not ghost_only(s)}
    errs = check(srcs)
    for e in errs:
        print(f"[dma-sites] FAIL {e}", file=sys.stderr)
    if errs:
        return 1
    print("[dma-sites] every DMA pin/unpin and IOMMU table write routes through the Verus dma_isolation decisions")
    if "--mutants" in sys.argv:
        bad = 0
        raw = srcs[PAGING]
        anchor = 'crate::dmaguard::claim_user(frame.addr())'
        if raw.count(anchor) != 3:
            print('[dma-sites] review user frame claim anchors', file=sys.stderr)
            return 1
        for match in re.finditer(re.escape(anchor), raw):
            changed = raw[:match.start()] + 'crate::dmaguard::Claim::Ok' + raw[match.end():]
            errors = user_claims(changed)
            if len(errors) != 1:
                print('[dma-sites] missing user claim was not isolated', file=sys.stderr)
                return 1
            print('[dma-sites] killed mutant:', errors[0])
        for what, f, old, new in MUTANTS:
            if srcs[f].count(old) != 1:
                print(f"[dma-sites] FAIL mutant '{what}': pattern not found exactly once in {f}", file=sys.stderr)
                bad = 1
                continue
            m = dict(srcs)
            m[f] = srcs[f].replace(old, new)
            if check(m):
                print(f"[dma-sites] killed mutant: {what}")
            else:
                print(f"[dma-sites] FAIL mutant survived: {what}", file=sys.stderr)
                bad = 1
        return bad
    return 0


if __name__ == "__main__":
    sys.exit(main())
