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
        if not m or any(len(v) > 19 for v in m.groups()):
            return False
        values.extend(map(int, m.groups()))
    pw, pu, idle, elapsed, thaw, rw, ru, total = values
    return (all(w >= 150000 and w*7//10 <= u <= w*13//10 for w, u in [(pw, pu), (rw, ru)])
            and elapsed >= 950000 and idle <= thaw < 100000 and 100000 <= total < 300000
            and total >= thaw + ru)


if __name__ == '__main__' and not accepted(Path(sys.argv[1]).read_bytes()):
    sys.exit('missing or inconsistent thaw billing measurements')
