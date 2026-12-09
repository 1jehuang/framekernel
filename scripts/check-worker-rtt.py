#!/usr/bin/env python3
"""Check the numerical warm-tool RTT gate only, never release or provenance."""
import argparse
import csv
import sys

TOOLS = ('bash', 'read', 'write', 'edit', 'apply_patch', 'agentgrep')
HEADER = ['arm', 'tool', 'concurrency', 'sample', 'status', 'elapsed_ns']


def check(stream, n):
    if n < 1000:
        raise ValueError('at least 1000 planned samples per stratum required')
    rows = csv.reader(stream, strict=True)
    if next(rows, []) != HEADER:
        raise ValueError(f'expected header {HEADER}')
    groups = {(a, t, c): {} for a in ('candidate', 'microvm') for t in TOOLS for c in ('1', '16')}
    for line, row in enumerate(rows, 2):
        if len(row) != len(HEADER):
            raise ValueError(f'line {line}: malformed sample')
        arm, tool, concurrency, index, status, elapsed = row
        group = groups.get((arm, tool, concurrency))
        if group is None or status != 'ok':
            raise ValueError(f'line {line}: unknown stratum or unsuccessful call')
        if not all(s.isascii() and s.isdecimal() for s in (index, elapsed)):
            raise ValueError(f'line {line}: expected unsigned decimal integers')
        index, elapsed = int(index), int(elapsed)
        if not 0 <= index < n or index in group or elapsed <= 0:
            raise ValueError(f'line {line}: unexpected, repeated or invalid sample')
        group[index] = elapsed
    for key, samples in groups.items():
        if len(samples) != n:
            raise ValueError(f'{key}: got {len(samples)} of {n} planned samples')
    results = []
    for tool in TOOLS:
        for c in ('1', '16'):
            cand, base = (sorted(groups[a, tool, c].values()) for a in ('candidate', 'microvm'))
            for percentile in (50, 99):
                i = (percentile * n + 99) // 100 - 1
                results.append((tool, c, percentile, cand[i], base[i], 10*cand[i] <= 11*base[i]))
    return results


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('samples', type=argparse.FileType('r', encoding='utf-8'))
    parser.add_argument('--planned-per-stratum', required=True, type=int)
    args = parser.parse_args()
    try:
        results = check(args.samples, args.planned_per_stratum)
    except (ValueError, csv.Error, OSError) as e:
        sys.exit(f'invalid RTT evidence: {e}')
    writer = csv.writer(sys.stdout)
    writer.writerow(('tool', 'concurrency', 'percentile', 'candidate_ns', 'microvm_ns', 'within_limit'))
    writer.writerows(results)
    sys.exit(0 if all(row[-1] for row in results) else 1)
