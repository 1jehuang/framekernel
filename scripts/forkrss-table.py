#!/usr/bin/env python3
"""Fork latency vs RSS table (markdown) from 4-way logs.

usage: forkrss-table.py RK_CONSOLE_LOG BASELINE_LOG...

Reads the fork_rss output (crates/usertest/fork_rss.c, one identical static
binary on every system): "FORKRSS mb=M fork_us=F rt_us=R fails=K n=N".
Untagged lines come from the rk console; baseline lines carry the runner tag
([linux-bench], [gvisor-systrap-bench], [gvisor-kvm-bench], [fc-bench]).
Cells: median fork() return-to-parent / fork+exit+wait round trip in us, with
fails=K shown whenever nonzero. Ratio: system rt / rk rt (>1 = rk faster).
Per-sample "FORKRSS_S mb=M i=I fork_us=F rt_us=R" lines feed a second table:
n, p10/p50/p90 and a 95% CI of the median per (size, system, metric), flagged
n<SAMPLES (default 30; scripts/benchstats.py).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import benchstats  # noqa: E402

SYSTEMS = [
    ("rk", "rust-kernel"),
    ("linux-bench", "AL2023"),
    ("gvisor-systrap-bench", "gVisor systrap"),
    ("gvisor-kvm-bench", "gVisor KVM"),
    ("fc-bench", "Firecracker"),
]
LINE = re.compile(r"(?:\[([a-z0-9-]+)\] )?FORKRSS mb=(\d+) (?:fork_us=(\d+) rt_us=(\d+) )?.*?fails=(\d+)(?: n=(\d+))?")
SAMPLE = re.compile(r"(?:\[([a-z0-9-]+)\] )?FORKRSS_S mb=(\d+) i=(\d+) fork_us=(\d+) rt_us=(\d+)")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    data, samples, seen = {}, {}, set()
    for i, p in enumerate(sys.argv[1:]):
        if not os.path.exists(p):
            continue
        for line in open(p, errors="replace"):
            s = SAMPLE.search(line)
            if s:
                tag = s.group(1) or ("rk" if i == 0 else None)
                key = (tag, int(s.group(2)), int(s.group(3)))
                if tag and key not in seen:  # console snapshots overlap
                    seen.add(key)
                    samples.setdefault((tag, key[1]), []).append((int(s.group(4)), int(s.group(5))))
                continue
            m = LINE.search(line)
            if not m:
                continue
            tag = m.group(1) or ("rk" if i == 0 else None)
            if tag is None:
                continue
            f = int(m.group(3)) if m.group(3) else None
            r = int(m.group(4)) if m.group(4) else None
            data[(tag, int(m.group(2)))] = (f, r, int(m.group(5)), m.group(6) or "?")
    if not data:
        print("(no FORKRSS samples)")
        return
    systems = [(t, n) for t, n in SYSTEMS if any(k[0] == t for k in data)]
    sizes = sorted({k[1] for k in data})
    hdr = ["RSS"] + [n for _, n in systems] + [f"{n}/rk" for t, n in systems if t != "rk"]
    print("| " + " | ".join(hdr) + " |")
    print("|" + "---|" * len(hdr))
    for mb in sizes:
        row = [f"{mb} MB"]
        for t, _ in systems:
            v = data.get((t, mb))
            if v is None:
                row.append("-")
            elif v[1] is None:
                row.append(f"all failed (fails={v[2]}, n={v[3]})")
            else:
                c = f"{v[0]} / {v[1]} us (n={v[3]})"
                row.append(c + (f" fails={v[2]}" if v[2] else ""))
        rk = data.get(("rk", mb))
        for t, _ in systems:
            if t == "rk":
                continue
            v = data.get((t, mb))
            row.append(f"{v[1] / rk[1]:.2f}" if rk and rk[1] and v and v[1] else "-")
        print("| " + " | ".join(row) + " |")
    print("\nCells: median fork() return / fork+_exit+waitpid round trip, us. "
          "fails = fork() returning -1 (counted, not timed).")
    want = int(os.environ.get("SAMPLES", "30"))
    short = []
    hdr = ["RSS", "system", "metric"] + benchstats.HEADER
    print("\n### Per-row distribution (us)\n")
    print("| " + " | ".join(hdr) + " |")
    print("|" + "---|" * len(hdr))
    for mb in sizes:
        for t, n in systems:
            xs = samples.get((t, mb))
            for j, metric in ((0, "fork"), (1, "rt")):
                if xs:
                    cells = benchstats.row([x[j] for x in xs], want, "{:.0f}")
                else:  # older binary: summary line only, or every fork failed
                    v = data.get((t, mb))
                    if v is None:
                        continue
                    cells = benchstats.row([], want)
                    if v[1] is not None:
                        cells[2], cells[4] = str(v[j]), "- (summary only)"
                if cells[-1]:
                    short.append(f"{t}/{mb}MB_{metric}")
                print("| " + " | ".join([f"{mb} MB", n, metric] + cells) + " |")
    print("\n" + benchstats.NOTE + " n counts successful forks only.")
    if short:
        print(f"\nSHORT RUN (n<{want}): " + ", ".join(short))


main()
