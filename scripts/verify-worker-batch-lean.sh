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
if hashlib.sha256(loop.encode()).hexdigest() != 'e8c38a9d2803356fd7d476c186499b30b4620cd790e0fd0deb1b6298460280ce':
    raise SystemExit('review batch model against the host checker')
guest = Path('../../crates/usertest/rebind_worker_thaw.c').read_bytes()
if hashlib.sha256(guest).hexdigest() != '3e8c48e4c16af7c5fafd64a28b4b55e617f75a00f9c3f6708363dc2bea2b9291':
    raise SystemExit('review guest RPC namespaces against Lean bounds')
p = Path('RkProofs/WorkerBatch.lean')
subprocess.run(['lean', '-DwarningAsError=true', str(p)], check=True)
for old, new in [('pending.erase r', 'pending'), ('pending = []', 'True'), ('batch < 16', 'batch < 17')]:
    source = p.read_text()
    if source.count(old) != 1:
        raise SystemExit('batch mutant drift: ' + old)
    run = subprocess.run(['lean', '--stdin'], input=source.replace(old, new),
                         capture_output=True, text=True)
    expected = 'Application type mismatch' if old == 'pending.erase r' else 'did not find equation'
    if old == 'batch < 16':
        expected = 'omega could not prove'
    if run.returncode != 1 or expected not in run.stdout:
        raise SystemExit('missing Lean rejection: ' + old)
    print('Rejected batch mutant:', old, '=>', new)
PY
