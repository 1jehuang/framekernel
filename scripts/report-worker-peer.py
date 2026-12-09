"""Validate ordered local guest worker RPC receipts, not a release SLO."""
import re
import statistics
import sys
from pathlib import Path


def observations(text, planned=32, order='isolated-first'):
    if not 1 <= planned <= 9999:
        raise ValueError('invalid planned worker calls')
    records = iter(line for line in text.splitlines() if line.startswith('PEER-'))

    def need(pattern):
        line = next(records, '<EOF>')
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError(f'expected {pattern!r}, got {line!r}')
        return tuple(map(int, match.groups()))

    results = {}
    phases = {'isolated-first': ('isolated', 'pressure'), 'pressure-first': ('pressure', 'isolated')}[order]
    free_blocks = []
    for phase in phases:
        if phase == 'pressure':
            owner, limit = need(r'PEER-LIMIT edge=0 pid=(\d+) bytes=(\d+) free_blocks=0 denied=ENOSPC')
        need(f'PEER-BEGIN phase={phase}')
        times = []
        for i in range(1, planned + 1):
            pid, ns = need(rf'PEER-RPC worker=([1-9]\d*) id={i} ok=1 ns=([1-9]\d*)')
            if i == 1:
                worker = pid
            if pid != worker:
                raise ValueError('worker changed')
            times.append(ns)
        free, = need(r'PEER-WORKER-END free_blocks_before=([1-9]\d*)')
        child, = need(rf'PEER-REAP phase={phase} pid=([1-9]\d*)')
        if child == worker:
            raise ValueError('worker cannot be its own controller')
        free_blocks.append(free)
        if phase == 'pressure':
            if owner in (child, worker) or not owner or limit != free * 4096:
                raise ValueError('missing independent workspace quota')
            need(f'PEER-LIMIT edge=1 pid={owner} bytes={limit} free_blocks=0 denied=ENOSPC')
        p99 = sorted(times)[(99 * planned + 99) // 100 - 1]
        results[phase] = (statistics.median(times), p99, max(times))
    if free_blocks[0] != free_blocks[1]:
        raise ValueError('unmatched workspace capacities')
    need('PEER-PASS')
    if next(records, None) is not None:
        raise ValueError('extra records')
    return results


def summaries(results, planned):
    return [f'{phase}: calls={planned} median_ns={median:g} p99_ns={p99} max_ns={maximum}'
            for phase, (median, p99, maximum) in results.items()]


def summarize(text, planned=32, order='isolated-first'):
    return summaries(observations(text, planned, order), planned)


def within_peer_budget(results):
    return results['pressure'][1] <= 2 * results['isolated'][1]


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('serial', type=Path)
    parser.add_argument('planned', type=int, nargs='?', default=32)
    parser.add_argument('order', choices=('isolated-first', 'pressure-first'), nargs='?', default='isolated-first')
    parser.add_argument('--check-p99', action='store_true', help='require 1000+ calls per arm and pressure p99 <= 2x isolated; not a release verdict')
    args = parser.parse_args()
    if args.check_p99 and args.planned < 1000:
        parser.error('--check-p99 requires at least 1000 planned calls per arm')
    results = observations(args.serial.read_text(errors='replace'), args.planned, args.order)
    print(*summaries(results, args.planned), sep='\n')
    if args.check_p99:
        ok = within_peer_budget(results)
        print('local numerical p99 comparison:', 'PASS' if ok else 'FAIL')
        sys.exit(0 if ok else 1)
