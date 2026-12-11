"""Check warm RPC / freeze / drop order, report raw serial-only measurements."""
import re
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text(errors='replace').splitlines()
rows = []
events = []
trees = {}
controller = None
for line in lines:
    if line.startswith('RETAIN-FAIL'):
        sys.exit('retained census reported failure')
    if line.startswith('LIVE-WORKER-FAIL'):
        sys.exit('worker reported failure during footprint run')
    if line.startswith('[tree]'):
        match = re.fullmatch(r'\[tree\] roots=(\d+) data=(\d+) tables=(\d+) live=(\d+) cache=(\d+) ambiguous=(\d+) zero=(\d+) nonzero=(\d+) complete=(\d+)', line, re.ASCII)
        if not match or len(rows) not in (2, 4) or len(rows) in trees:
            sys.exit('unexpected tree census')
        trees[len(rows)] = tuple(map(int, match.groups()))
        events.append('tree')
    elif line.startswith('[retained]'):
        match = re.fullmatch(r'\[retained\] live=(\d+) frames=(\d+) witness=(\d+) tables=(\d+) cas=(\d+) heap_bytes=(\d+)', line, re.ASCII)
        if not match:
            sys.exit(f'invalid census: {line}')
        rows.append(match.groups())
        events.append(match[1])
    elif line.startswith('LIVE-RPC'):
        match = re.fullmatch(r'LIVE-RPC controller=([1-9][0-9]*) id=([12]) ok', line, re.ASCII)
        if not match or (controller is not None and controller != match[1]):
            sys.exit('unexpected footprint RPC or controller change')
        controller = match[1]
        events.append('rpc' + match[2])
    elif line == 'FOOTPRINT-PASS':
        events.append('pass')
if events != ['0', 'rpc1', '0', 'tree', '1', '0', 'rpc2', 'tree', '1', '0', 'pass']:
    sys.exit(f'incomplete or out-of-order measurements: {events}')
report = ['phase,handles,allocated_frames,witness,root_only_tables,cas_frames,heap_requested_bytes']
for phase, row in zip(('controller', 'warm', 'retained', 'dropped', 'reaped_retained', 'reaped_dropped'), rows):
    report.append(','.join((phase, *row)))

if trees.keys() != {2, 4}:
    sys.exit('missing frozen descendant census')
report.append('phase,roots,frozen_only_data,frozen_only_tables,also_live_noncache,immutable_cache,ambiguous,zero,nonzero,drop_delta_minus_candidates')
for i, phase in ((2, 'retained'), (4, 'reaped_retained')):
    roots, data, tables, live, cache, ambiguous, zero, nonzero, complete = trees[i]
    if roots != 2 or not tables or not live or not cache or complete != 1 or ambiguous or zero + nonzero != data:
        sys.exit(f'incomplete or ambiguous tree census: {trees[i]}')
    delta = int(rows[i][1]) - int(rows[i+1][1])
    report.append(','.join(map(str, (phase, roots, data, tables, live, cache, ambiguous, zero, nonzero, delta-data-tables))))
if trees[4][1] <= trees[2][1]:
    sys.exit('reaping the live worker did not reveal retained data')
print('\n'.join(report))
