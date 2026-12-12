#!/usr/bin/env bash
# Review fence only, not a Rust parser or a proof of source correspondence.
# Re-review the manual model and its trust assumptions before changing pins.
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
python3 - <<'PY'
from hashlib import sha256
from pathlib import Path
import re
import subprocess

hal = Path('../../crates/hal/src')
mm = (hal / 'mm.rs').read_text()
plan = (hal / 'mm_plan.rs').read_text()
for src, decl in [((hal / 'boot.rs').read_text(), 'pub const PAGE_SIZE: u64 = 4096;'),
                  (plan, 'pub const PAGE: u64 = 4096;'),
                  (mm, 'use crate::boot::{BootInfo, MAX_MEMORY_REGIONS, MemoryRegion, PAGE_SIZE};')]:
    if src.splitlines().count(decl) != 1:
        raise SystemExit('review page size: ' + decl)

# Pin the full zero_frame body (both backends), guard, atomic reads, wrapper
# and executable saturation predicate, not just the Verus specification.
def matches(src, name, pin):
    bodies = re.findall(r'^[^\n]*\bfn ' + name + r'\(.*?^}', src, re.M | re.S)
    return len(bodies) == 1 and sha256(bodies[0].encode()).hexdigest() == pin

for src, name, pin in [
    (mm, 'zero_frame', '5120fd3ec4448cfc9bca4df7f7cb844fae5d4b1cc0b3a378acda668c717aa701'),
    (mm, 'frame_write_admitted', 'e8758e0f3b8fc4ca00ccf6c3930665e86de08910d4a4898b40efa12b59ef005c'),
    (mm, 'is_kernel_reserved_frame', 'cb7b6acc0d80e8beda4b277fa3c40f18db395909d86d396290a689e86ae6f88f'),
    (mm, 'page_overlaps_range', 'f0994a87c4d5c006a16ac13710ae39e5611261de6f497b632aa21198dc5353ae'),
    (plan, 'page_overlaps_range', 'a5b8227109b077e51cb2ac9d566af8470f3e032f18075815466bf85b84e5c41c'),
]:
    if not matches(src, name, pin):
        raise SystemExit('review frame admission projection: ' + name)
    if name == 'zero_frame' and matches(src.replace('if !frame_write_admitted(frame)',
                                                    'if false'), name, pin):
        raise SystemExit('missed bypassed guard')

proof = Path('RkProofs/FrameAdmission.lean')
subprocess.run(['lean', '-DwarningAsError=true', str(proof)], check=True)
text = proof.read_text()
for old, new in [('page + 4096', 'page + 4095'), ('page < stop', 'page ≤ stop'),
                 ('addr % 4096 = 0 ∧ ¬', 'True ∧ ¬')]:
    mutant = text.replace(old, new, 1)
    run = subprocess.run(['lean', '--stdin'], input=mutant, capture_output=True, text=True)
    if not run.returncode or 'omega could not prove' not in run.stdout:
        raise SystemExit(f'unexpected mutation result for {new}: {run.stdout}{run.stderr}')
    print(f'frame admission: rejected {old} -> {new}')
PY
