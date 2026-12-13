"""Require one bounded post-teardown DMA ledger in the guest verdict."""
import re, sys
if sys.argv[2:] not in ([], ['--bios']):
    sys.exit('usage: check-dma-ledger.py LOG [--bios]')
bios = []
with open(sys.argv[1], 'rb') as stream:
    rows = []
    for line in stream:
        if b'legacy BIOS boot' in line:
            bios.append(line)
        if not line.startswith(b'[verdict] '):
            continue
        body = line[:-1].removesuffix(b'\r')
        if not line.endswith(b'\n') or b'\r' in body:
            sys.exit('FAIL: malformed DMA verdict record framing')
        rows.append(body.split())
if sys.argv[2:] and (len(bios) != 1 or not re.fullmatch(
        rb'\[rust-kernel\] legacy BIOS boot via Multiboot2 \(high half: image at 0xffff[89a-f][0-9a-f]{11}\)\r?\n', bios[0])):
    sys.exit('FAIL: expected one complete BIOS high-half receipt')
fields = [field for row in rows for field in row if field.startswith(b'dma_ledger=')]
if len(rows) != 1 or len(fields) != 1:
    sys.exit('FAIL: expected one verdict with one DMA ledger')
m = re.fullmatch(rb'dma_ledger=(0|[1-9][0-9]{0,19})/([1-9][0-9]{0,19})', fields[0])
if not m:
    sys.exit('FAIL: malformed DMA ledger')
used, capacity = map(int, m.groups())
if max(used, capacity) >= 1 << 64:
    sys.exit('FAIL: malformed DMA ledger (counter exceeds u64)')
if used > min(capacity, 64):
    sys.exit(f'FAIL: inconsistent or excessive retained grants: {used}/{capacity}')
print(f'DMA ledger within teardown budget: {used}/{capacity}')
