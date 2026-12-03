#!/usr/bin/env python3
"""Four-system comparison table (markdown) for README/report.

usage: bench-table.py GUEST_CONSOLE_LOG BASELINE_LOG...

GUEST_CONSOLE_LOG: rust-kernel console with `[bench] tsc_hz=` and the
  end-of-run `[bench-summary] LABEL n= first= med= ... cyc` lines.
BASELINE_LOG: any of aws-linux-baseline ([linux-bench]), aws-gvisor-baseline
  ([gvisor-systrap-bench], [gvisor-kvm-bench]), aws-firecracker-baseline
  ([fc-bench]) outputs; per-sample `NAME sample=I rc=0 ns=` lines.

Cells are median ms (n). Ratio columns are baseline_median / rust-kernel_median
(>1.00 means rust-kernel is faster). Missing data prints '-'; nothing is
extrapolated.
"""
import re
import statistics as st
import os
import sys

# baseline workload name -> guest [bench-summary] label
GUEST_LABEL = {
    "std_link": "/workspace/std_app.rs",
    "cargo_build": "build",
}
SYSTEMS = [
    ("linux-bench", "AL2023"),
    ("gvisor-systrap-bench", "gVisor systrap"),
    ("gvisor-kvm-bench", "gVisor KVM"),
    ("fc-bench", "Firecracker"),
]


def guest(path):
    hz, out, runs, last = None, {}, {}, None
    for line in open(path, errors="replace"):
        # Streamed per-sample lines; the first of each consecutive run is the
        # acceptance sample (excluded, as in [bench-summary]).
        m = re.search(r"\[bench-sample\] (\S+) i=(\d+) cyc=(\d+)", line)
        if m and (m.group(1), m.group(2)) not in runs.get("_seen", set()):
            runs.setdefault("_seen", set()).add((m.group(1), m.group(2)))
            if last != m.group(1):
                runs[m.group(1)] = []  # first sample of a run: acceptance
            else:
                runs[m.group(1)].append(int(m.group(3)))
            last = m.group(1)
        m = re.search(r"\[bench\] tsc_hz=(\d+)", line)
        if m:
            hz = int(m.group(1))
        m = re.search(r"\[bench-summary\] (\S+) n=(\d+) first=\d+ med=(\d+) ", line)
        if m:
            out[m.group(1)] = (int(m.group(3)), int(m.group(2)))  # last wins
    if hz is None:
        sys.exit("guest log has no [bench] tsc_hz= line")
    # Truncated run (TTL kill): no summary, use the streamed samples.
    for k, v in runs.items():
        if k != "_seen" and k not in out and v:
            out[k] = (st.median(v), len(v))
    return {k: (c * 1e3 / hz, n) for k, (c, n) in out.items()}


def baselines(paths):
    data, seen = {}, set()
    for p in paths:
        for line in open(p, errors="replace"):
            m = re.search(r"\[([a-z0-9-]+-bench)\] (\S+) sample=(\d+) rc=0 ns=(\d+)", line)
            if not m or m.group(1, 2, 3) in seen:
                continue
            seen.add(m.group(1, 2, 3))
            data.setdefault(m.group(1), {}).setdefault(m.group(2), []).append(int(m.group(4)) / 1e6)
    return data


# Retired workloads: historical rows stay readable but are labeled, never compared.
RETIRED = {
    "scripted_43-timed-waits": "RETIRED: rk-only, invalid on Linux (non-Linux errno asserts); see 44-timed-waits-linux",
}


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    g, b = guest(sys.argv[1]), baselines(sys.argv[2:])
    want = int(os.environ.get("SAMPLES", "0"))
    short = []

    def cell(ms, n, who):
        if want and n < want:
            short.append(who)
            return f"{ms:.1f} (n={n}<{want})"
        return f"{ms:.1f} ({n})"
    systems = [(t, n) for t, n in SYSTEMS if t in b]
    names = []
    for t, _ in systems:
        names += [w for w in b[t] if w not in names]
    hdr = ["workload", "rust-kernel"] + [n for _, n in systems] + [f"{n}/rk" for _, n in systems]
    print("| " + " | ".join(hdr) + " |")
    print("|" + "---|" * len(hdr))
    for w in [n for n in names if n not in RETIRED]:
        label = GUEST_LABEL.get(w, w.removeprefix("scripted_"))
        rk = g.get(label)
        row = [w, cell(rk[0], rk[1], f"rust-kernel/{w}") if rk else "-"]
        ratios = []
        for t, _ in systems:
            xs = b[t].get(w)
            med = st.median(xs) if xs else None
            row.append(cell(med, len(xs), f"{t}/{w}") if xs else "-")
            ratios.append(f"{med / rk[0]:.2f}" if xs and rk else "-")
        print("| " + " | ".join(row + ratios) + " |")
    if short:
        print(f"\nSHORT RUN (n<{want}, e.g. TTL kill; medians cover completed samples only): " + ", ".join(short))
    for w, note in RETIRED.items():
        rk = g.get(w.removeprefix("scripted_"))
        if rk or any(w in b[t] for t, _ in systems):
            print(f"\n{w}: {note}" + (f" (rk median {rk[0]:.1f} ms, n={rk[1]})" if rk else ""))


if __name__ == "__main__":
    main()
