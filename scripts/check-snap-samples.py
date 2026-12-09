#!/usr/bin/env python3
"""Require every metric from every requested round of a single QEMU run."""
import argparse
import re

METRICS = ('freeze', 'thaw', 'fork', 'first_cmd', 'cmd')
PREFIX = '[rk-snap] snap_'
ROW = re.compile(r'\[rk-snap\] snap_([0-9]+)m_([a-z_]+) sample=([0-9]+) rc=0 ns=([0-9]+)')


def check(lines, sizes, rounds):
    if rounds < 1 or not sizes or min(sizes) < 1 or len(set(sizes)) != len(sizes):
        raise ValueError('expected unique positive sizes and positive round count')
    seen = set()
    for line in lines:
        if PREFIX not in line:
            continue
        # The guest shares the serial console: a kernel print can precede the tag.
        record = line[line.index(PREFIX):].rstrip('\r\n')
        if re.match(r'\[rk-snap\] snap_[0-9]+m (?:ready |kernel )', record):
            continue
        if re.fullmatch(r'\[rk-snap\] snap_[0-9]+m done', record):
            continue
        m = ROW.fullmatch(record)
        if not m:
            raise ValueError('malformed or failed snapshot sample: ' + line.strip())
        size, metric, i, ns = m.groups()
        key = (int(size), metric, int(i))
        if key in seen or key[0] not in sizes or metric not in METRICS or key[2] >= rounds or int(ns) <= 0:
            raise ValueError(f'unexpected, duplicate or nonpositive sample: {key}')
        seen.add(key)
    for size in sizes:
        for metric in METRICS:
            for i in range(rounds):
                if (size, metric, i) not in seen:
                    raise ValueError(f'missing {size}m {metric} sample={i}')
    return len(seen)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('log', type=argparse.FileType('r', encoding='utf8', errors='replace'))
    p.add_argument('rounds', type=int)
    p.add_argument('sizes', type=int, nargs='+')
    a = p.parse_args()
    try:
        print(f'[snap-qemu] verified {check(a.log, a.sizes, a.rounds)} distinct metric samples')
    except ValueError as error:
        p.exit(1, f'[snap-qemu] FAIL: {error}\n')
