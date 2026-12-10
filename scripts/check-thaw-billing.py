"""Validate the single-runnable-worker guest fixture's cumulative CPU ledger."""
import re
import sys
from pathlib import Path


def accepted(log):
    lines = [line for line in log.splitlines() if line.startswith((b'BILL ', b'THAW-BILL-'))]
    patterns = [rb'BILL busy parent wall_us=(\d+) usage_us=(\d+)',
                rb'BILL parent idle_delta_us=(\d+)',
                rb'BILL thaw elapsed_us=(\d+) ledger_delta_us=(\d+)',
                rb'BILL busy restored wall_us=(\d+) usage_us=(\d+)',
                rb'BILL parent after reap delta_us=(\d+)', rb'THAW-BILL-PASS']
    if len(lines) != len(patterns):
        return False
    values = []
    for pattern, line in zip(patterns, lines):
        m = re.fullmatch(pattern, line)
        # The x86-64 guest prints these measurements with %ld, without padding.
        if not m or any(len(v) > 19 or (len(v) > 1 and v.startswith(b'0'))
                        or int(v) >= 1 << 63 for v in m.groups()):
            return False
        values.extend(map(int, m.groups()))
    pw, pu, idle, elapsed, thaw, rw, ru, total = values
    return (all(w >= 150000 and 7*w <= 10*u <= 13*w for w, u in [(pw, pu), (rw, ru)])
            and elapsed >= 950000 and idle <= thaw < 100000 and 100000 <= total < 300000
            and total >= thaw + ru)


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipt', type=Path)
    args = parser.parse_args()
    try:
        valid = accepted(args.receipt.read_bytes())
    except OSError as exc:
        sys.exit(f'unreadable thaw billing receipt: {exc}')
    if not valid:
        sys.exit('missing or inconsistent thaw billing measurements')
