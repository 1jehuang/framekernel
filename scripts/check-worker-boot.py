#!/usr/bin/env python3
"""Check the declared cold worker boot budget on supplied host-clock observations."""
import argparse
import csv
import sys

HEADER = 'sample,provision_start_ns,handoff_ns,worker_ready_ns,first_result_ns,status'.split(',')


def check(stream, planned):
    if planned < 100:
        raise ValueError('at least 100 planned cold boots required')
    rows = csv.reader(stream, strict=True)
    if next(rows, []) != HEADER:
        raise ValueError('unexpected header')
    samples = {}
    for line, row in enumerate(rows, 2):
        if len(row) != len(HEADER) or row[-1] != 'matched':
            raise ValueError(f'line {line}: missing or unsuccessful first result')
        if not all(s.isascii() and s.isdecimal() for s in row[:-1]):
            raise ValueError(f'line {line}: expected unsigned decimal timestamps and sample ID')
        i, start, handoff, ready, result = map(int, row[:-1])
        if i >= planned or i in samples or not start <= handoff < ready <= result:
            raise ValueError(f'line {line}: invalid sample ID or event order')
        samples[i] = handoff - start, ready - handoff, result - ready, result - start
    if len(samples) != planned:
        raise ValueError(f'got {len(samples)} of {planned} planned boots')
    ranks = [(p * planned + 99) // 100 - 1 for p in (50, 99)]
    return [tuple(ordered[i] for i in ranks) for ordered in map(sorted, zip(*samples.values()))]


def meets_budget(stats):
    median, p99 = stats[1]
    return median <= 100_000_000 and p99 <= 250_000_000


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('samples', type=argparse.FileType('r', encoding='utf8'))
    parser.add_argument('--planned', type=int, required=True)
    args = parser.parse_args()
    try:
        stats = check(args.samples, args.planned)
    except (ValueError, OSError, csv.Error) as e:
        sys.exit(f'invalid cold boot evidence: {e}')
    for name, (median, p99) in zip(('provision_to_handoff', 'handoff_to_ready', 'ready_to_result', 'provision_to_result'), stats):
        print(f'{name}: p50_ns={median} p99_ns={p99}')
    sys.exit(0 if meets_budget(stats) else 1)
