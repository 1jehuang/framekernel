#!/usr/bin/env python3
"""Pool qbench [bench-sample] lines across boot rounds.

usage: scripts/qbench-stats.py OUTDIR TAG [TAG...]
Reads OUTDIR/qb-TAG.rK.serial.log for every round K. For each workload it
prints, per tag, pooled p10/p50/p90 (Mcyc) over all samples of all rounds,
the number of rounds, and the between-round spread (min..max of per-round
medians, as % of the pooled median). For every tag after the first, it
prints the p50 delta vs the first tag with a 95% bootstrap CI that resamples
whole ROUNDS (the unit of host drift), then samples within them. A CI that
does not contain 0 is reported as a difference; otherwise "no difference".
Pass the same rev twice (A A) for an A/A control of the harness itself.
A/A validation (070839e x2, 5 rounds, cloud KVM): 23/24 workloads "no
difference"; the one false call was an n=5 single-sample-per-boot probe.
"""
import collections
import glob
import random
import re
import sys

SAMPLE = re.compile(r"\[bench-sample\] (\S+) i=\d+ cyc=(\d+)")
# Per-call microbench samples (stat_bench.c), pooled as kcyc rows `stat_KIND_kcyc`.
STAT = re.compile(r"\[stat-bench\] (\S+) sample=\d+ cyc_per_call=(\d+)")


def q(v, p):
    v = sorted(v)
    return v[min(len(v) - 1, int(p * len(v)))]


def load(out, tag):
    """{workload: [[samples of round 1], [round 2], ...]}"""
    rounds = collections.defaultdict(list)
    files = sorted(
        glob.glob(f"{out}/qb-{glob.escape(tag)}.r*.serial.log"),
        key=lambda f: int(re.search(r"\.r(\d+)\.serial\.log$", f).group(1)),
    )
    for f in files:
        per = collections.defaultdict(list)
        with open(f, errors="ignore") as fh:
            for line in fh:
                m = SAMPLE.search(line)
                if m:
                    per[m.group(1)].append(int(m.group(2)) / 1e6)
                m = STAT.search(line)
                if m:
                    per[f"stat_{m.group(1)}_kcyc"].append(int(m.group(2)) / 1e3)
        for k, v in per.items():
            rounds[k].append(v)
    return rounds


def boot_median(rounds, rng):
    pick = [rng.choice(rounds) for _ in rounds]
    flat = [rng.choice(r) for r in pick for _ in r]
    return q(flat, 0.5)


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    out, tags = sys.argv[1], sys.argv[2:]
    data = {t: load(out, t) for t in tags}
    names = []
    for t in tags:
        for k in data[t]:
            if k not in names:
                names.append(k)
    rng = random.Random(1)
    print("[qbench-stats] pooled over rounds; Mcyc p10/p50/p90; spread = per-round median min..max")
    for k in names:
        print(f"  {k}")
        base = data[tags[0]].get(k)
        for t in tags:
            rs = data[t].get(k)
            if not rs:
                print(f"    {t:<16} (no samples)")
                continue
            flat = [x for r in rs for x in r]
            med = q(flat, 0.5)
            rm = [q(r, 0.5) for r in rs]
            line = (
                f"    {t:<16} n={len(flat)} rounds={len(rs)} "
                f"{q(flat, .1):.1f}/{med:.1f}/{q(flat, .9):.1f} "
                f"spread {100 * (min(rm) / med - 1):+.1f}..{100 * (max(rm) / med - 1):+.1f}%"
            )
            if t != tags[0] and base:
                b50 = q([x for r in base for x in r], 0.5)
                ds = sorted(
                    100 * (boot_median(rs, rng) / boot_median(base, rng) - 1)
                    for _ in range(2000)
                )
                lo, hi = ds[50], ds[1949]
                verdict = "no difference" if lo <= 0 <= hi else ("slower" if lo > 0 else "faster")
                line += f"  d50 {100 * (med / b50 - 1):+.1f}% CI95 [{lo:+.1f},{hi:+.1f}] {verdict}"
                if len(rs) < 3 or len(base) < 3:
                    line += " (rounds<3: CI unreliable)"
                elif len(flat) < 10:
                    line += " (n<10: expect ~1 in 20 false calls)"
            print(line)


if __name__ == "__main__":
    main()
