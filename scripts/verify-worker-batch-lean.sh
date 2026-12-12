#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
python3 - <<'PY'
from pathlib import Path
import hashlib, subprocess

# Manual projection: dictionary entries become unique pairs, membership is
# checked before deletion. Require review if the Python batch loop changes.
host = Path('../../scripts/live-worker-host.py').read_text()
loop = host[host.index('    pending = '):host.index('    row = stream.readline(1024)')]
if hashlib.sha256(loop.encode()).hexdigest() != '2ea157fd0dd825c98e31b60f991bd6b58801c566f9312741d4fb2c73b58fa9fd':
    raise SystemExit('review batch model against the host checker')
p = Path('RkProofs/WorkerBatch.lean')
subprocess.run(['lean', '-DwarningAsError=true', str(p)], check=True)
for old, new in [('pending.erase r', 'pending'), ('pending = []', 'True')]:
    source = p.read_text()
    if source.count(old) != 1:
        raise SystemExit('batch mutant drift: ' + old)
    run = subprocess.run(['lean', '--stdin'], input=source.replace(old, new),
                         capture_output=True, text=True)
    expected = 'Application type mismatch' if old == 'pending.erase r' else 'did not find equation'
    if run.returncode != 1 or expected not in run.stdout:
        raise SystemExit('missing Lean rejection: ' + old)
    print('Rejected batch mutant:', old, '=>', new)
PY
