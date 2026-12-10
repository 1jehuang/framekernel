"""Validate one exercised NVMe MSI-X receipt from a single boot."""
import re
import sys

prefix = b'[rust-kernel] NVMe irq_live='
error = 'FAIL: expected one complete exercised NVMe IRQ receipt'
row = None
with open(sys.argv[1], 'rb') as serial:
    for line in serial:
        if prefix in line:
            if not line.startswith(prefix) or row is not None or not line.endswith(b'\n'):
                sys.exit(error)
            row = line[:-1].removesuffix(b'\r')
match = re.fullmatch(re.escape(prefix) +
    rb'true polls=0 irq_cmds=([1-9][0-9]{0,19}) irq_wakes=(0|[1-9][0-9]{0,19}) device_irqs=([1-9][0-9]{0,19})', row) if row is not None else None
if not match or any(int(field) >= 1 << 64 for field in match.groups()):
    sys.exit(error)
