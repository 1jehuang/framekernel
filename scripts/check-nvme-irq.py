"""Validate one exercised NVMe MSI-X receipt from a single boot."""
import re
import sys

prefix = b'[rust-kernel] NVMe irq_live='
with open(sys.argv[1], 'rb') as serial:
    rows = [line.rstrip(b'\r\n') for line in serial if line.startswith(prefix)]
match = re.fullmatch(re.escape(prefix) +
    rb'true polls=0 irq_cmds=([1-9][0-9]{0,19}) irq_wakes=(0|[1-9][0-9]{0,19}) device_irqs=([1-9][0-9]{0,19})', rows[0]) if len(rows) == 1 else None
if not match or any(int(field) >= 1 << 64 for field in match.groups()):
    sys.exit('FAIL: expected one complete exercised NVMe IRQ receipt')
