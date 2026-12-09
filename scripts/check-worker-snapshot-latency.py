"""Check supplied local freeze/thaw timings, not collector provenance."""
import argparse
import csv
import sys

HEADER = 'sample workspace_bytes freeze_start_ns frozen_ns thaw_start_ns thawed_ns status'.split()
LIMIT_NS = 25_000_000


def check(stream, planned):
    rows = csv.reader(stream, strict=True)
    if planned < 100 or next(rows, None) != HEADER:
        raise ValueError('need at least 100 planned observations and the specified header')
    seen, freeze, thaw = set(), [], []
    for line, row in enumerate(rows, 2):
        if (len(row) != len(HEADER) or row[-1] != 'matched' or
                not all(s.isascii() and s.isdecimal() for s in row[:-1])):
            raise ValueError(f'line {line}: incomplete or failed observation')
        i, size, start, frozen, resume, thawed = map(int, row[:-1])
        if (i in seen or i >= planned or size != 1 << 30 or
                not start < frozen <= resume < thawed):
            raise ValueError(f'line {line}: invalid sample identity, workspace, or timing')
        seen.add(i)
        freeze.append(frozen - start)
        thaw.append(thawed - resume)
    if len(seen) != planned:
        raise ValueError(f'got {len(seen)} of {planned} planned observations')
    index = (99 * planned + 99) // 100 - 1
    return sorted(freeze)[index], sorted(thaw)[index]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('samples', type=argparse.FileType('r', encoding='utf8'))
    parser.add_argument('--planned', type=int, required=True)
    args = parser.parse_args()
    try:
        f, t = check(args.samples, args.planned)
    except (ValueError, OSError, csv.Error) as error:
        sys.exit(f'invalid snapshot latency evidence: {error}')
    print(f'freeze_p99_ns={f} thaw_p99_ns={t} limit_ns={LIMIT_NS}')
    sys.exit(int(max(f, t) > LIMIT_NS))
