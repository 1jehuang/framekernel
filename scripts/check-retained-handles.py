"""Report deltas from the live source, before any retained handles."""
import re
import sys
from pathlib import Path

text = Path(sys.argv[1]).read_text(errors='replace').replace('\r', '')
rows = []
finished = False
for line in text.splitlines():
    if line.startswith('RETAIN-FAIL'):
        sys.exit('retained handle fixture reported failure')
    if line == 'RETAIN-PASS':
        if finished:
            sys.exit('duplicate retained handle completion')
        finished = True
    if line.startswith('[retained]'):
        if finished:
            sys.exit('sample after retained handle completion')
        match = re.fullmatch(r'\[retained\] live=(\d+) frames=(\d+) witness=(\d+) tables=(\d+) cas=(\d+) heap_bytes=(\d+)', line, re.ASCII)
        if not match:
            sys.exit(f'malformed sample: {line}')
        rows.append(tuple(map(int, match.groups())))
if [r[0] for r in rows] != [0, 1, 2, 4, 8, 16, 8, 4, 2, 1, 0] or not finished:
    sys.exit('missing or out-of-order retained handle evidence')
_, f0, _, _, c0, h0 = rows[0]
if rows[-1] != rows[0]:
    sys.exit(f'post-drop counters did not return to baseline: {rows[0]} -> {rows[-1]}')
report = []
for count, frames, witness, tables, cas, heap in rows:
    if witness != count:
        sys.exit(f'expected {count} distinct non-source anonymous frames, observed {witness}')
    residual = frames-f0-witness-tables-(cas-c0)
    if residual < 0 or (count and tables < count) or (not count and tables):
        sys.exit(f'inconsistent table attribution at {count} handles: tables={tables}, remaining={residual}')
    report.append((count, frames-f0, witness, tables, cas-c0, residual, heap-h0))
print('handles,allocated_frames_delta,private_witness_frames,private_table_frames,shared_cas_frames_delta,unclassified_frames_delta,heap_requested_bytes_delta')
for row in report:
    print(*row, sep=',')
