#!/usr/bin/env python3
"""Check the ordered records emitted by one two-CPU NMI guest."""
import re
import sys
from pathlib import Path


def check(log):
    prefix = b'[rust-kernel] P0.5 NMI '
    records = [line[len(prefix):] for line in log.splitlines() if line.startswith(prefix)]
    patterns = [rb'IPI: taken on own IST2 by 1/1 APs \(kernel context\)',
                rb'hammer: status=0 nmis=(\d+) ring3=(\d+) gs_window=(\d+) at_syscall_entry=(\d+) gs_bad=0 gs_none=0',
                rb'totals: (\d+) taken, (\d+) in Ring 3',
                rb'paranoid GS: window=(\d+) at_syscall_entry=(\d+) bad=0 none=0']
    if len(records) != len(patterns):
        raise ValueError('missing or duplicate NMI records')
    values = []
    for record, pattern in zip(records, patterns):
        match = re.fullmatch(pattern, record)
        if not match:
            raise ValueError(f'unexpected NMI record: {record[:160]!r}')
        values.extend(map(int, match.groups()))
    hammer, user_hammer, window0, entry0, total, user, window, entry = values
    if not (total > 100 and 0 < user <= total and user_hammer <= min(user, hammer)
            and hammer <= total and window0 <= window and entry0 <= entry and entry > 0):
        raise ValueError('inconsistent NMI counts or missing syscall entry observation')
    return total, user


if __name__ == '__main__':
    try:
        total, user = check(Path(sys.argv[1]).read_bytes())
    except ValueError as error:
        sys.exit(f'FAIL: {error}')
    print(f'PASS: {total} NMIs ({user} in Ring 3), AP NMI on IST2')
