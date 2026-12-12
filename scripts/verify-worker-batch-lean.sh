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
loop = host[host.index('    pending = '):host.index('    if stream.read(1):')]
if hashlib.sha256(loop.encode()).hexdigest() != '054038c2225475e106fd8c92ae1889de7b7592a66143aa6fd0180ba7dfff95af':
    raise SystemExit('review batch model against the host checker')
guest = Path('../../crates/usertest/rebind_worker_thaw.c').read_bytes()
if hashlib.sha256(guest).hexdigest() != '9054826c2bd343a308489692bb5b4bf58913b95f9df0dfa9d1d094d95c1a4eda':
    raise SystemExit('review guest RPC namespaces against Lean bounds')
p = Path('RkProofs/WorkerBatch.lean')
subprocess.run(['lean', '-DwarningAsError=true', str(p)], check=True)
for old, new in [('pending.erase r', 'pending'), ('pending = []', 'True'), ('batch < 16', 'batch < 17'), ('poll < 500', 'poll < 501')]:
    source = p.read_text()
    if source.count(old) != 1:
        raise SystemExit('batch mutant drift: ' + old)
    run = subprocess.run(['lean', '--stdin'], input=source.replace(old, new),
                         capture_output=True, text=True)
    expected = 'Application type mismatch' if old == 'pending.erase r' else 'did not find equation'
    if old in ('batch < 16', 'poll < 500'):
        expected = 'omega could not prove'
    if run.returncode != 1 or expected not in run.stdout:
        raise SystemExit('missing Lean rejection: ' + old)
    print('Rejected batch mutant:', old, '=>', new)
PY
