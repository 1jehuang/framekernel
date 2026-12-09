"""Validate ordered local guest worker RPC receipts, not a release SLO."""
import re
import statistics
import sys
from pathlib import Path


def summarize(text, planned=32):
    if not 1 <= planned <= 9999:
        raise ValueError('invalid planned worker calls')
    records = iter(line for line in text.splitlines() if line.startswith('PEER-'))

    def need(pattern):
        line = next(records, '<EOF>')
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError(f'expected {pattern!r}, got {line!r}')
        return tuple(map(int, match.groups()))

    summaries = []
    for phase in ('isolated', 'pressure'):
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
        if phase == 'isolated':
            baseline = free
        elif free != baseline or child == owner or not owner or limit != free * 4096:
            raise ValueError('missing independent workspace quota')
        p99 = sorted(times)[(99 * planned + 99) // 100 - 1]
        summaries.append(f'{phase}: calls={planned} median_ns={statistics.median(times):g} p99_ns={p99} max_ns={max(times)}')
    need(f'PEER-LIMIT edge=1 pid={owner} bytes={limit} free_blocks=0 denied=ENOSPC')
    need('PEER-PASS')
    if next(records, None) is not None:
        raise ValueError('extra records')
    return summaries


if __name__ == '__main__':
    print(*summarize(Path(sys.argv[1]).read_text(errors='replace'), int(sys.argv[2]) if len(sys.argv) == 3 else 32), sep='\n')
