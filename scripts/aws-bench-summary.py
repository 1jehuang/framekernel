#!/usr/bin/env python3
"""usage: bench-summary.py GUEST_CONSOLE_ALL_LOG LINUX_HARNESS_LOG
Guest: first [workload] line per name is the acceptance run (dropped as warm-up),
the rest are workload-bench samples. Times from TSC cycles / 2.4 GHz (cpuid15).
'/bin/cargo test' appears for 20-cargo-test and 30-cargo-vendor-test: split by
magnitude (>2.5 s = vendor test)."""
import re, sys, statistics as st
def stats(xs): return f"n={len(xs)} med={st.median(xs):.1f} min={min(xs):.1f} max={max(xs):.1f}"
g, seen = {}, set()
for line in open(sys.argv[1], errors="replace"):
    line = line.strip()
    m = re.search(r"^\[workload\] (.+?) status=0 cycles=(\d+)", line)
    if not m or line in seen: continue
    seen.add(line)
    k, ms = m.group(1).strip(), int(m.group(2)) / 2.4e6
    if k == "/bin/cargo test": k += " (vendor)" if ms > 2500 else " (20)"
    g.setdefault(k, []).append(ms)
L, seen = {}, set()
for line in open(sys.argv[2], errors="replace"):
    m = re.search(r"\[linux-bench\] (\S+) sample=(\d+) rc=0 ns=(\d+)", line)
    if not m or m.group(1, 2) in seen: continue
    seen.add(m.group(1, 2))
    L.setdefault(m.group(1), []).append(int(m.group(3)) / 1e6)
print("guest ms:")
for k, v in g.items(): print(f"  {k}: {stats(v[1:]) if len(v) > 1 else stats(v) + ' (single)'}")
print("AL2023 ms:")
for k, v in L.items(): print(f"  {k}: {stats(v)}")
