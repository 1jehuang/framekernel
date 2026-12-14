#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
python3 - <<'PY'
from pathlib import Path
from hashlib import sha256
import re
import subprocess

# Manual projection, not Rust extraction. Review complete function bodies on
# drift, including clear/tick/flush order and forwarding to reclaim_leaf.
src = Path('../../crates/hal/src')
paging = (src / 'paging.rs').read_text()
if (paging.count('STALE_SEQ') != 2 or
    'static STALE_SEQ: AtomicU64 = AtomicU64::new(1);' not in paging or
    'pub(crate) use crate::tlb_retire::may_retire;' not in paging):
    raise SystemExit('review stale ticket initialization, writers and retirement import')

pins = {
    ('tlb_retire.rs', 'reclaim_leaf'): 'd8851b183725b258e3172fc1e39d0e6075f3b5bf43fdb090fa0ba0fd7439f31b',
    ('tlb_retire.rs', 'reclaim_stale'): 'c5c11f11f292c93ca9ada3a17f30bc4abe968e5769cf6081b1b4b93ba6ab8b0d',
    ('paging.rs', 'stale_tick'): 'd6014f352be6b25294c441c18352d4bff7cabb5ba1827976fde9545ad245d046',
    ('paging.rs', 'stale_tick_from'): '1a74c0e386df2c2997c60ffb91f83af20078792e12ba40457477e55a04f97c95',
    ('paging.rs', 'unmap_4k_stale'): '3d63219bd687cd7c9056667658384ced34a4911cf37fda3b740123b0cff6482d',
    ('paging.rs', 'flush_stale'): 'bfcbbf99cb92a7a33b84525806708054157cca473b655c7a9c3e4a652914d150',
    ('paging.rs', 'retire_stale'): '4a5fb692f520449ffe8db0a89d9deaa71951a7ea75f1ca16b7ebd4fd18ce5187',
    ('tlb_ack.rs', 'next_generation'): 'c9503650cd3f0b183a5c31b7aabdb2de93a8c0a8c12ad4a8f8ba7a6a2d8ab8eb',
    ('tlb_retire.rs', 'may_retire'): 'ff6c439441b5d49b978cfdc98b3a89c4cf015ac3090cf461ab37de33f925bbea',
}
for (file, name), expected in pins.items():
    code = (src / file).read_text()
    indent = '    ' if name in ('unmap_4k_stale', 'flush_stale', 'retire_stale') else ''
    pattern = r'^(' + indent + r')(?=[a-z])[^\n]*?\bfn ' + name + r'\(.*?\n\1}'
    matches = list(re.finditer(pattern, code, re.M | re.S))
    if len(matches) != 1:
        raise SystemExit(f'expected one {file}:{name}')
    body = matches[0][0]
    if sha256(body.encode()).hexdigest() != expected:
        raise SystemExit(f'review stale ticket projection for {file}:{name}')

proof = Path('RkProofs/StaleTickets.lean')
lean = proof.read_text()
if sha256(lean.encode()).hexdigest() != 'f644f4b32ebdae9c718dd99eccc86ad3951cc61e6af8c994903850b4d817d170':
    raise SystemExit('review Lean projection against Rust pins')
subprocess.run(['lean', '-DwarningAsError=true', str(proof)], check=True)
for before, after in [('then old else', 'then 0 else'),
                      ('ticket leaf < ticket ack', 'ticket leaf ≤ ticket ack')]:
    if lean.count(before) != 1:
        raise SystemExit('review stale ticket mutant: ' + before)
    result = subprocess.run(['lean', '--stdin'], input=lean.replace(before, after),
                            text=True, capture_output=True)
    if not result.returncode or 'omega could not prove' not in result.stdout:
        raise SystemExit(f'unexpected mutant result: {result.stdout}{result.stderr}')
    print('stale tickets: rejected ' + after)
PY
