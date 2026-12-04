#!/usr/bin/env python3
"""Cost-contract gate: a frame from mm::alloc_frame / alloc_frame_charged /
alloc_contiguous (or the kernel's alloc_frame_reclaim) is already zeroed by
mm::scrub_before_exposure (Kani: cost_fresh_frame_zeroed_exactly_once).
Fail if zero_frame is called on such a frame within the next few lines."""
import pathlib, re, sys
root = pathlib.Path(__file__).resolve().parent.parent
alloc = re.compile(r"let\s+(?:Ok\()?\(?(\w+)\)?\s*=.*\b(alloc_frame|alloc_frame_charged|alloc_contiguous|alloc_frame_reclaim)\(\)")
bad = []
for p in (root / "crates").rglob("*.rs"):
    lines = p.read_text().splitlines()
    for i, line in enumerate(lines):
        m = alloc.search(line)
        if not m:
            continue
        var = m.group(1)
        for j in range(i + 1, min(i + 8, len(lines))):
            if re.search(rf"zero_frame\(&?{var}\)", lines[j]):
                bad.append(f"{p.relative_to(root)}:{j+1}: re-zeroes fresh frame `{var}`")
            if re.search(rf"\blet\s+(mut\s+)?{var}\b", lines[j]):
                break
for b in bad:
    print(b)
sys.exit(1 if bad else 0)
