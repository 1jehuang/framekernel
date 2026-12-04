#!/usr/bin/env python3
"""Live-snapshot comparison table (markdown) from 4-way logs.

usage: snap-table.py LOG...   (rk console + linux/gvisor/fc baseline logs)

Reads "[TAG] snap_<S>m_<metric> sample=I rc=0 ns=N" lines (snap_bench rk in
the guest, scripts/snap-bench-host.py on the baseline hosts). Cells are
median ms (n); '-' = no data (e.g. CRIU unavailable, or fork for CRIU, which
cannot restore a second concurrent copy). With SAMPLES set, cells with fewer
samples are flagged n<SAMPLES (TTL kill). Ratio columns: system / rk.
A second table gives every (size, metric, system) row n, p10/p50/p90 and a 95%
CI of the median (scripts/benchstats.py); SAMPLES defaults to 30.
"""
import os
import re
import statistics as st
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import benchstats  # noqa: E402

SYSTEMS = [
    ("rk-snap", "rust-kernel"),
    ("linux-snap", "host-kernel CRIU*"),
    ("gvisor-systrap-snap", "gVisor systrap"),
    ("gvisor-kvm-snap", "gVisor KVM"),
    ("fc-snap", "Firecracker"),
]
METRICS = ["freeze", "fork", "thaw", "first_cmd", "cmd"]
LINE = re.compile(r"\[([a-z0-9-]+-snap)\] snap_(\d+)m_([a-z_]+) sample=(\d+) rc=0 ns=(\d+)")


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    data, seen, notes = {}, set(), []
    for p in sys.argv[1:]:
        if not os.path.exists(p):
            continue
        for line in open(p, errors="replace"):
            m = LINE.search(line)
            if m:
                key = m.group(1, 2, 3, 4)
                if key not in seen:  # console snapshots overlap
                    seen.add(key)
                    data.setdefault((m.group(1), int(m.group(2)), m.group(3)), []).append(int(m.group(5)) / 1e6)
            elif "criu unavailable" in line or "criu needs root" in line or "[snap-bench-host]" in line:
                note = re.sub(r"^.*?(\[[a-z-]+\])", r"\1", line.strip())
                if note not in notes:
                    notes.append(note)
    want = int(os.environ.get("SAMPLES", "30"))
    systems = [(t, n) for t, n in SYSTEMS if any(k[0] == t for k in data)]
    sizes = sorted({k[1] for k in data})
    if not data:
        print("(no live-snapshot samples)")
    short = []
    # CRIU is userspace checkpoint/restore on the host kernel, not a sandbox
    # snapshot: shown for reference, never as a ratio against rk.
    others = [(t, n) for t, n in systems if t not in ("rk-snap", "linux-snap")]
    hdr = ["size", "metric"] + [n for _, n in systems] + [f"{n}/rk" for _, n in others]
    if data:
        print("| " + " | ".join(hdr) + " |")
        print("|" + "---|" * len(hdr))
    for s in sizes:
        for metric in METRICS:
            row, med = [f"{s} MB", metric], {}
            for t, _ in systems:
                xs = data.get((t, s, metric))
                if not xs:
                    # CRIU cannot restore a second copy beside the live one.
                    row.append("n/a: pid clash" if (t, metric) == ("linux-snap", "fork") else "-")
                    continue
                med[t] = st.median(xs)
                flag = f"n={len(xs)}<{want}" if want and len(xs) < want else str(len(xs))
                if want and len(xs) < want:
                    short.append(f"{t}/{s}m_{metric}")
                row.append(f"{med[t]:.3f} ({flag})")
            rk = med.get("rk-snap")
            row += [f"{med[t] / rk:.1f}x" if t in med and rk else "-" for t, _ in others]
            print("| " + " | ".join(row) + " |")
    if data:
        print("\n### Per-row distribution (ms)\n")
        hdr = ["size", "metric", "system"] + benchstats.HEADER
        print("| " + " | ".join(hdr) + " |")
        print("|" + "---|" * len(hdr))
        for s in sizes:
            for metric in METRICS:
                for t, n in systems:
                    xs = data.get((t, s, metric))
                    if xs:
                        print("| " + " | ".join([f"{s} MB", metric, n] + benchstats.row(xs, want, "{:.3f}")) + " |")
        print("\n" + benchstats.NOTE)
    if short:
        print(f"\nSHORT RUN (n<{want}; medians cover completed samples only): " + ", ".join(short))
    print("\nfreeze = checkpoint of the running 3-process tree; thaw = restore to running; "
          "fork = a second concurrent restore of the same snapshot; first_cmd = thaw start "
          "to the restored tree finishing `git status` + target/ freshness walk; cmd = that "
          "command alone.")
    if any(t == "linux-snap" for t, _ in systems):
        print("\n*host-kernel CRIU: userspace checkpoint/restore (criu 4.x) of the same tree "
              "on the bare host Linux kernel, no isolation boundary and no fork. Reference "
              "only: not a like-for-like peer of rk's in-kernel snapshot, so no ratio column.")
    for n in notes:
        print(f"\n{n}")


if __name__ == "__main__":
    main()
