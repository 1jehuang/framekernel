"""Require one bounded post-teardown DMA ledger in the guest verdict."""
import re, sys
with open(sys.argv[1], 'rb') as stream:
    rows = []
    for line in stream:
        if not line.startswith(b'[verdict] '):
            continue
        body = line[:-1].removesuffix(b'\r')
        if not line.endswith(b'\n') or b'\r' in body:
            sys.exit('FAIL: malformed DMA verdict record framing')
        rows.append(body.split())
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
