"""Check warm RPC / freeze / drop order, report raw serial-only measurements."""
import re
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text(errors='replace').splitlines()
rows = []
events = []
for line in lines:
    if line.startswith('[retained]'):
        match = re.fullmatch(r'\[retained\] live=(\d+) frames=(\d+) witness=(\d+) tables=(\d+) cas=(\d+) heap_bytes=(\d+)', line)
        if not match:
            sys.exit(f'invalid census: {line}')
        rows.append(match.groups())
        events.append(match[1])
    elif match := re.fullmatch(r'LIVE-RPC controller=\d+ id=(\d+) ok', line):
        events.append('rpc' + match[1])
    elif line == 'FOOTPRINT-PASS':
        events.append('pass')
if events != ['0', 'rpc1', '0', '1', '0', 'rpc2', '1', '0', 'pass']:
    sys.exit(f'incomplete or out-of-order measurements: {events}')
print('phase,handles,allocated_frames,witness,root_only_tables,cas_frames,heap_requested_bytes')
for phase, row in zip(('controller', 'warm', 'retained', 'dropped', 'reaped_retained', 'reaped_dropped'), rows):
    print(phase, *row, sep=',')
