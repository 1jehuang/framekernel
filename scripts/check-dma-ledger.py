"""Require one bounded post-teardown DMA ledger in the guest verdict."""
import re, sys
with open(sys.argv[1], 'rb') as stream:
    rows = [line.split() for line in stream if line.startswith(b'[verdict] ')]
fields = [field for row in rows for field in row if field.startswith(b'dma_ledger=')]
if len(rows) != 1 or len(fields) != 1:
    sys.exit('FAIL: expected one verdict with one DMA ledger')
m = re.fullmatch(rb'dma_ledger=(0|[1-9][0-9]*)/([1-9][0-9]*)', fields[0])
if not m:
    sys.exit('FAIL: malformed DMA ledger')
used, capacity = map(int, m.groups())
if used > min(capacity, 64):
    sys.exit(f'FAIL: inconsistent or excessive retained grants: {used}/{capacity}')
print(f'DMA ledger within teardown budget: {used}/{capacity}')
