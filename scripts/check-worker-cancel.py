#!/usr/bin/env python3
"""Validate supplied worker cancellation samples, not their provenance."""
import argparse
import csv
import sys

HEADER = ['sample', 'accepted_ns', 'reaped_ns', 'live_descendants', 'peer_result', 'status']
LIMIT_NS = 2_000_000_000


def check(stream, planned):
    if planned < 100:
        raise ValueError('at least 100 independent planned cancellations required')
    rows = csv.reader(stream, strict=True)
    if next(rows, []) != HEADER:
        raise ValueError(f'expected header {HEADER}')
    samples = {}
    for line, row in enumerate(rows, 2):
        if len(row) != len(HEADER):
            raise ValueError(f'line {line}: malformed receipt')
        sample, start, end, live, peer, status = row
        if not all(s.isascii() and s.isdecimal() for s in (sample, start, end, live)):
            raise ValueError(f'line {line}: expected unsigned decimal integers')
        i, start, end, live = map(int, (sample, start, end, live))
        if i >= planned or i in samples or end < start:
            raise ValueError(f'line {line}: invalid index or reversed timestamps')
        if live or peer != 'matched' or status != 'reaped':
            raise ValueError(f'line {line}: cancellation or peer correctness failure')
        samples[i] = end - start
    if len(samples) != planned:
        raise ValueError(f'got {len(samples)} of {planned} planned samples')
    return sorted(samples.values())[(99 * planned + 99) // 100 - 1]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('samples', type=argparse.FileType('r', encoding='utf8'))
    parser.add_argument('--planned', required=True, type=int)
    args = parser.parse_args()
    try:
        p99 = check(args.samples, args.planned)
    except (ValueError, OSError, csv.Error) as e:
        sys.exit(f'invalid cancellation evidence: {e}')
    print(f'planned={args.planned} p99_ns={p99} limit_ns={LIMIT_NS}')
    sys.exit(0 if p99 <= LIMIT_NS else 1)
