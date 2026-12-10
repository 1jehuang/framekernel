"""Check the two distinct four-vCPU core scheduling observations in a guest log."""
import re
import sys
from pathlib import Path

PREFIX = r'^\[rust-kernel\] P1\.4 core-sched'
SIBLING = PREFIX + r': CPU 0 \+ sibling CPU (\d+) \(2 threads/core\): tenant (\d+) held off while tenant (\d+) owned the core, ran after release \(waits=(\d+), leaked claims=0\)$'
CONCURRENT = PREFIX + r" concurrent: tenant (\d+) held CPU 0's core while tenant (\d+) ran Ring 3 on CPU (\d+) \(session tenant (\d+); owners (\d+)/(\d+), leaked claims=0\)$"


def check(text):
    receipts = [s.removesuffix('\r') for s in text.split('\n') if s.startswith('[rust-kernel] P1.4 core-sched')]
    if len(receipts) != 2:
        raise ValueError('expected exactly two guest probe receipts')
    first, second = re.fullmatch(SIBLING, receipts[0]), re.fullmatch(CONCURRENT, receipts[1])
    if not first or not second:
        raise ValueError('missing, malformed or out-of-order core probe')
    sib, blocked, holder, waits = map(int, first.groups())
    a, b, far, session, owner0, ownerfar = map(int, second.groups())
    if not (0 < sib < 4 and 0 < far < 4 and sib != far and waits > 0):
        raise ValueError('missing distinct non-BSP sibling and remote CPU observations')
    # The production ownership word reserves 16 of its 64 bits for holders.
    if any(not 0 < tenant < (1 << 48) for tenant in (blocked, holder, a, b, session)):
        raise ValueError('tenant ID cannot be represented in a core ownership word')
    if blocked == holder:
        raise ValueError('sibling exclusion did not exercise two tenants')
    if len({a, b, session}) != 3 or (owner0, ownerfar) != (a, b):
        raise ValueError('session, dispatched tenants or sampled owners do not establish separation')


if __name__ == '__main__':
    try:
        check(Path(sys.argv[1]).read_bytes().decode('ascii', errors='replace'))
    except (OSError, ValueError) as exc:
        sys.exit(f'invalid SMT receipt: {exc}')
