#!/usr/bin/env python3
"""P3.1: turn real strace traces into seeds for the `dispatch` fuzz target.

usage: fuzz-dispatch-seeds.py OUT_DIR TRACE...
Each TRACE is `strace -f -n -e raw=all -o TRACE cmd` output (syscall numbers,
hex args). Every 64-call window becomes one seed in the format
`kernel::fuzz_api::dispatch` decodes: 7 little-endian u64s (nr, a1..a6) per
call. exit/exit_group are dropped (the harness skips them anyway).
"""
import hashlib
import os
import re
import struct
import sys

LINE = re.compile(r"^(?:\d+\s+)?\[\s*(\d+)\]\s+\w+\((.*)\)\s+=")
WINDOW = 64


def parse_arg(a: str) -> int:
    a = a.strip()
    try:
        return int(a, 0) & (2**64 - 1)
    except ValueError:
        return 0


def calls(path):
    with open(path, errors="replace") as f:
        for line in f:
            if "unfinished" in line or "resumed>" in line:
                continue
            m = LINE.match(line)
            if not m:
                continue
            nr = int(m.group(1))
            if nr in (60, 231):
                continue
            args = [parse_arg(a) for a in m.group(2).split(",")] if m.group(2) else []
            args = (args + [0] * 6)[:6]
            yield struct.pack("<7Q", nr, *args)


def main():
    out, traces = sys.argv[1], sys.argv[2:]
    os.makedirs(out, exist_ok=True)
    n = 0
    for t in traces:
        cs = list(calls(t))
        # Overlapping windows so mid-trace state (open fds, cwd) is reachable.
        for i in range(0, max(1, len(cs)), WINDOW // 2):
            blob = b"".join(cs[i : i + WINDOW])
            if not blob:
                continue
            name = hashlib.sha1(blob).hexdigest()
            with open(os.path.join(out, name), "wb") as f:
                f.write(blob)
            n += 1
    print(f"fuzz-dispatch-seeds: {n} seeds from {len(traces)} traces -> {out}")


if __name__ == "__main__":
    main()
