"""Validate ordered receipts from the trusted local QEMU fixture, not attestation."""
import argparse
import re
import sys

parser = argparse.ArgumentParser()
parser.add_argument('mode', choices=['protected', 'refused', 'xboot'])
parser.add_argument('log')
args = parser.parse_args()
markers = (b'tenant memory quota:', b'memcg launch quota:', b'IOMMU: VT-d unit',
           b'interrupt remapping', b'IOMMU ok:', b'acceptance entering /bin/snap_host_worker', b'acceptance entering /bin/snap_xboot',
           b'UEFI handoff failed:', b'PANIC:', b'DMA untranslated')
with open(args.log, 'rb') as stream:
    rows = [line for line in stream if any(marker in line for marker in markers)]

if args.mode == 'refused':
    patterns = [rb'UEFI handoff failed: RkMemMax required']
else:
    patterns = [
        rb'tenant memory quota: Firmware\(131072\)',
        rb'memcg launch quota: 131072 frames',
        rb'IOMMU: VT-d unit at (0x[1-9a-f][0-9a-f]{0,12}000) interrupt remapping on '
        rb'\(256 IRTEs, all blocked; compat format blocked\)',
        rb'IOMMU: VT-d unit 0 at (0x[0-9a-f]+) translating '
        rb'\(4-level, include_all=false, 1 fault regs\)',
        rb'IOMMU ok: VT-d blocked NVMe DMA to unmapped frame \([1-9][0-9]{0,19} fault\(s\) recorded\)',
        rb'acceptance entering /bin/snap_host_worker heap=[0-9]+K',
    ]
    if args.mode == 'xboot':
        # Recovery-only guests test DMA isolation, not memory quota enforcement.
        patterns[:2] = [rb'tenant memory quota: None']
        patterns[-1] = rb'acceptance entering /bin/snap_xboot heap=[0-9]+K'
if len(rows) != len(patterns):
    sys.exit(f'FAIL: wrong number of {args.mode} boot receipts: {len(rows)}')
units = []
for i, (line, pattern) in enumerate(zip(rows, patterns)):
    match = re.fullmatch(rb'\[rust-kernel\] ' + pattern + rb'\r?\n', line)
    if not match:
        sys.exit(f'FAIL: malformed or out-of-order {args.mode} receipt {i+1}: {line[:200]!r}')
    units.extend(match.groups())
if args.mode != 'refused' and units[0] != units[1]:
    sys.exit('FAIL: interrupt remapping and translation use different VT-d units')
print(f'live-worker boot: {args.mode} receipts OK')
