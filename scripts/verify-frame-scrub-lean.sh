#!/usr/bin/env bash
# Check the manual projection from the Verus trace suffix to a Nat-indexed
# sequence. The separate verify-verus gate proves the postcondition itself.
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
python3 - <<'PY'
from pathlib import Path
import subprocess

rust = Path('../../crates/hal/src/frame_scrub.rs').read_text()
lean = Path('RkProofs/FrameScrub.lean').read_text()
for fragment in ('pub const PAGE: u64 = 4096;', 'requires head + count * PAGE <= u64::MAX,',
                 'final(s).calls().len() == old(s).calls().len() + count,',
                 '''forall|j: int| 0 <= j < count ==>
            #[trigger] final(s).calls()[old(s).calls().len() + j] == head + j * PAGE,'''):
    if rust.count(fragment) != 1:
        raise SystemExit('review the Verus scrub trace projection: ' + fragment)
trace = '∀ j, j < count → calls j = head + j * 4096'
if lean.count(trace) != 1:
    raise SystemExit('review the Lean scrub trace projection')
subprocess.run(['lean', '-DwarningAsError=true', 'RkProofs/FrameScrub.lean'], check=True)
for stride in (4095, 4097):
    mutant = lean.replace(trace, trace.replace('4096', str(stride)))
    run = subprocess.run(['lean', '--stdin'], input=mutant, capture_output=True, text=True)
    if not run.returncode or 'omega could not prove' not in run.stdout:
        raise SystemExit(f'unexpected result for stride {stride}: {run.stdout}{run.stderr}')
    print(f'frame scrub: rejected stride {stride}')
PY
