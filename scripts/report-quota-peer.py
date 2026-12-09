"""Check actual guest transcript in order and summarize only validated preads."""
import re
import statistics
import sys
from pathlib import Path


def summarize(path):
    rows = iter(line for line in path.read_text(errors="replace").splitlines()
                if line.startswith("PEER-"))

    def need(pattern):
        line = next(rows, "<EOF>")
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError(f"expected {pattern!r}, got {line!r}")
        return tuple(map(int, match.groups()))

    results = []
    for phase in ("isolated", "pressure"):
        if phase == "pressure":
            owner, limit = need(r"PEER-LIMIT edge=0 pid=(\d+) bytes=(\d+) free_blocks=0 denied=ENOSPC")
        need(f"PEER-BEGIN phase={phase}")
        times = []
        for i in range(32):
            pid, latency = need(rf"PEER-READ pid=(\d+) id={i} bytes=4096 ok=1 ns=(\d+)")
            if i == 0:
                reader = pid
            if pid != reader:
                raise ValueError("reader changed during batch")
            times.append(latency)
        free, = need(rf"PEER-END pid={reader} free_blocks=(\d+) failures=0")
        child, = need(rf"PEER-REAP phase={phase} pid=(\d+)")
        if phase == "isolated":
            baseline_free = free
        if (not child or not reader or not free or free != baseline_free or
                (phase == "pressure" and (child == owner or limit != free * 4096))):
            raise ValueError("no independently charged peer observed")
        results.append(f"{phase}: child={child} guest_pid={reader} requests=32 validated_bytes=131072 failures=0 "
                       f"overlap_reads={32 if phase == 'pressure' else 0} "
                       f"pread_median_ns={statistics.median(times):g} pread_max_ns={max(times)}")
    need(f"PEER-LIMIT edge=1 pid={owner} bytes={limit} free_blocks=0 denied=ENOSPC")
    need("PEER-PASS")
    if next(rows, None) is not None:
        raise ValueError("extra guest records")
    print(*results, sep="\n")


if __name__ == "__main__":
    summarize(Path(sys.argv[1]))
